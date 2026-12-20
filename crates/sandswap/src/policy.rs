//! Dynamic egress policy model, evaluation and policy-service client.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use http::header::{HeaderName, HeaderValue};
use ipnet::IpNet;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::config::EgressConfig;
use crate::identity::SandswapIdentity;

/// Transport protocol of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
	Tcp,
	Udp,
}

impl std::fmt::Display for Protocol {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Protocol::Tcp => write!(f, "tcp"),
			Protocol::Udp => write!(f, "udp"),
		}
	}
}

/// Identity lookup request sent to the policy service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRequest {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub deployment: Option<u64>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub agent_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub sandfs_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub epoch: Option<u64>,
}

impl From<&SandswapIdentity> for PolicyRequest {
	fn from(identity: &SandswapIdentity) -> Self {
		Self {
			deployment: identity.deployment,
			agent_id: identity.agent_id.clone(),
			sandfs_id: identity.sandfs_id.clone(),
			epoch: identity.epoch,
		}
	}
}

/// Policy document returned by the policy service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDocument {
	#[serde(default)]
	pub policy_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub generation: Option<u64>,
	/// Cache TTL hint; 0 uses the gateway's configured default.
	#[serde(default)]
	pub ttl_seconds: u64,
	/// Verdict when no rule matches. Defaults to deny.
	#[serde(default)]
	pub default_action: PolicyAction,
	#[serde(default)]
	pub rules: Vec<PolicyRule>,
	/// Optional per-identity rate limits for new connections/sessions/requests.
	#[serde(default)]
	pub rate_limit: Option<RateLimit>,
}

/// Policy-level per-identity rate limits. Burst defaults to max(rate, 1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimit {
	#[serde(default)]
	pub tcp_connections_per_second: Option<f64>,
	#[serde(default)]
	pub udp_sessions_per_second: Option<f64>,
	#[serde(default)]
	pub http_requests_per_second: Option<f64>,
	#[serde(default)]
	pub burst: Option<f64>,
}

impl RateLimit {
	pub fn burst_for(&self, rate: f64) -> f64 {
		self.burst.unwrap_or_else(|| rate.max(1.0))
	}
}

impl Default for PolicyDocument {
	fn default() -> Self {
		Self {
			policy_id: String::new(),
			generation: None,
			ttl_seconds: 0,
			default_action: PolicyAction::Deny,
			rules: Vec::new(),
			rate_limit: None,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
	Allow,
	#[default]
	Deny,
}

/// How a rule may inspect traffic after the L4/SNI match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Inspection {
	/// Raw TCP or TLS SNI passthrough without decryption.
	Passthrough,
	/// Terminate TLS with a CA-issued certificate and inspect HTTP requests.
	TlsIntercept,
	/// Inspect plaintext HTTP requests.
	Http,
}

/// HTTP request constraints for intercepted requests.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpMatch {
	/// Allowed HTTP methods (case-insensitive); empty means any method.
	#[serde(default)]
	pub methods: Vec<String>,
	/// Allowed path prefixes; empty means any path.
	#[serde(default)]
	pub path_prefixes: Vec<String>,
	/// Allowed authority host patterns (exact, `*.example.com`, or `*`).
	/// Empty means the request authority must equal the TLS SNI host.
	#[serde(default)]
	pub authorities: Vec<String>,
	/// Allow HTTP Upgrade (WebSocket) requests through the inspected proxy.
	/// Default false; upgraded tunnels are pinned to this rule's decision.
	#[serde(default)]
	pub allow_upgrades: bool,
	/// Request body inspection rules (buffer up to maxBytes; block patterns).
	#[serde(default)]
	pub request_body: Option<BodyMatch>,
	/// Response body inspection rules (buffer up to maxBytes; block patterns).
	#[serde(default)]
	pub response_body: Option<BodyMatch>,
}

/// Body inspection settings for intercepted HTTP requests or responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BodyMatch {
	/// Maximum body bytes to buffer for inspection. Exceeding is denied.
	/// Defaults to 1 MiB; values above 64 MiB are rejected.
	#[serde(default)]
	pub max_bytes: Option<u64>,
	/// Case-insensitive regular expressions; a matching body is denied.
	#[serde(default)]
	pub block_patterns: Vec<String>,
}

const DEFAULT_BODY_INSPECTION_MAX_BYTES: u64 = 1024 * 1024;
const MAX_BODY_INSPECTION_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Compiled body inspection matcher.
#[derive(Debug, Clone)]
pub struct CompiledBodyMatch {
	pub max_bytes: usize,
	patterns: Vec<BytesRegex>,
}

impl CompiledBodyMatch {
	pub fn is_blocked(&self, body: &[u8]) -> bool {
		self.patterns.iter().any(|pattern| pattern.is_match(body))
	}
}

/// Intercepted HTTP request attributes for policy evaluation.
#[derive(Debug, Clone, Copy)]
pub struct HttpFlow<'a> {
	pub method: &'a str,
	pub path: &'a str,
	/// Request authority host (Host header or absolute URI), lowercased without port.
	pub authority: Option<&'a str>,
}

/// One policy rule. Deny rules override allow rules.
///
/// A rule with `sni` set defaults to TLS SNI passthrough: it matches only when
/// the connection carries a matching SNI, and the gateway dials the resolved
/// SNI hostname rather than the client-chosen destination IP. Adding
/// `inspection: tlsIntercept` (or HTTP constraints/effects) enables HTTPS
/// interception and per-request HTTP rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRule {
	#[serde(default)]
	pub id: String,
	pub action: PolicyAction,
	/// Protocols the rule applies to; empty means both TCP and UDP.
	#[serde(default)]
	pub protocols: Vec<Protocol>,
	/// Destination ports the rule applies to; empty means any port.
	#[serde(default)]
	pub ports: Vec<u16>,
	/// Destination CIDRs (matched against the original destination IP).
	#[serde(default)]
	pub destination_cidrs: Vec<String>,
	/// TLS SNI patterns: exact hostname, `*.example.com` suffix wildcard, or `*`.
	#[serde(default)]
	pub sni: Vec<String>,
	/// Inspection mode. Defaults to passthrough for SNI rules and HTTP
	/// inspection when HTTP constraints/effects are present on non-SNI rules.
	#[serde(default)]
	pub inspection: Option<Inspection>,
	/// HTTP request constraints, valid with `tlsIntercept` or `http` inspection.
	#[serde(default)]
	pub http: Option<HttpMatch>,
	/// Request headers set/replaced on intercepted HTTP requests.
	#[serde(default)]
	pub set_headers: HashMap<String, String>,
	/// Credential names injected into intercepted HTTP requests.
	#[serde(default)]
	pub credentials: Vec<String>,
}

/// Information about one flow used for policy evaluation.
#[derive(Debug, Clone, Copy)]
pub struct FlowInfo<'a> {
	pub protocol: Protocol,
	/// Original destination chosen by the sandbox.
	pub destination: SocketAddr,
	/// TLS SNI, when TCP and sniffed.
	pub sni: Option<&'a str>,
	/// HTTP request attributes during request-phase (intercepted) evaluation.
	pub http: Option<HttpFlow<'a>>,
}

/// Where an allowed flow should be dialed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialTarget {
	/// Dial the original destination socket address.
	Original(SocketAddr),
	/// Dial the resolved SNI hostname at `port` (TLS passthrough).
	Sni { host: String, port: u16 },
	/// Terminate TLS for `host` and proxy HTTP requests upstream.
	TlsIntercept { host: String, port: u16 },
	/// Inspect plaintext HTTP and dial the original destination.
	HttpOriginal(SocketAddr),
}

/// Effects attached to an allow rule, applied to intercepted HTTP requests.
#[derive(Debug, Clone, Default)]
pub struct RuleEffects {
	pub set_headers: Vec<(HeaderName, HeaderValue)>,
	pub credentials: Vec<String>,
	pub allow_upgrades: bool,
	pub request_body: Option<CompiledBodyMatch>,
	pub response_body: Option<CompiledBodyMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
	Allow {
		rule: String,
		target: DialTarget,
	},
	Deny {
		rule: Option<String>,
		reason: String,
	},
}

/// Compiled policy ready for per-flow evaluation.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
	pub policy_id: String,
	pub generation: Option<u64>,
	pub ttl: Duration,
	pub default_action: PolicyAction,
	rules: Vec<CompiledRule>,
	rate_limit: Option<RateLimit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleMode {
	L4,
	Passthrough,
	TlsIntercept,
	Http,
}

#[derive(Debug, Clone)]
struct CompiledHttp {
	methods: Vec<String>,
	path_prefixes: Vec<String>,
	authorities: Vec<SniPattern>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
	id: String,
	action: PolicyAction,
	protocols: Vec<Protocol>,
	ports: Vec<u16>,
	cidrs: Vec<IpNet>,
	sni: Vec<SniPattern>,
	mode: RuleMode,
	http: Option<CompiledHttp>,
	effects: RuleEffects,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SniPattern {
	Any,
	Exact(String),
	Suffix(String),
}

fn normalize_sni(host: &str) -> String {
	host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn valid_hostname(host: &str) -> bool {
	!host.is_empty()
		&& host.len() <= 253
		&& host.split('.').all(|label| {
			!label.is_empty()
				&& label.len() <= 63
				&& label
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
				&& !label.starts_with('-')
				&& !label.ends_with('-')
		})
}

impl SniPattern {
	fn parse(raw: &str) -> anyhow::Result<Self> {
		let raw = raw.trim().to_ascii_lowercase();
		if raw == "*" {
			return Ok(Self::Any);
		}
		if let Some(suffix) = raw.strip_prefix("*.") {
			if !valid_hostname(suffix) {
				bail!("invalid SNI wildcard pattern {raw:?}");
			}
			return Ok(Self::Suffix(suffix.to_string()));
		}
		if raw.contains('*') || !valid_hostname(&raw) {
			bail!("invalid SNI pattern {raw:?}");
		}
		Ok(Self::Exact(raw))
	}

	fn matches(&self, normalized_sni: &str) -> bool {
		match self {
			Self::Any => !normalized_sni.is_empty(),
			Self::Exact(exact) => normalized_sni == exact,
			Self::Suffix(suffix) => {
				normalized_sni.len() > suffix.len() + 1
					&& normalized_sni.ends_with(suffix)
					&& normalized_sni.as_bytes()[normalized_sni.len() - suffix.len() - 1] == b'.'
			},
		}
	}
}

fn compile_body_match(
	rule_id: &str,
	kind: &str,
	match_: Option<BodyMatch>,
) -> anyhow::Result<Option<CompiledBodyMatch>> {
	let Some(match_) = match_ else {
		return Ok(None);
	};
	let max_bytes = match_
		.max_bytes
		.unwrap_or(DEFAULT_BODY_INSPECTION_MAX_BYTES);
	if max_bytes == 0 || max_bytes > MAX_BODY_INSPECTION_MAX_BYTES {
		bail!(
			"policy rule {rule_id:?}: {kind} body maxBytes must be between 1 and {MAX_BODY_INSPECTION_MAX_BYTES}"
		);
	}
	let mut patterns = Vec::with_capacity(match_.block_patterns.len());
	for pattern in &match_.block_patterns {
		let compiled = BytesRegexBuilder::new(pattern)
			.case_insensitive(true)
			.build()
			.with_context(|| {
				format!("policy rule {rule_id:?}: invalid {kind} body pattern {pattern:?}")
			})?;
		patterns.push(compiled);
	}
	Ok(Some(CompiledBodyMatch {
		max_bytes: max_bytes as usize,
		patterns,
	}))
}

impl CompiledRule {
	fn matches(&self, flow: &FlowInfo<'_>, connection_phase: bool) -> bool {
		if !self.protocols.is_empty() && !self.protocols.contains(&flow.protocol) {
			return false;
		}
		if !self.ports.is_empty() && !self.ports.contains(&flow.destination.port()) {
			return false;
		}
		if !self.cidrs.is_empty()
			&& !self
				.cidrs
				.iter()
				.any(|cidr| cidr.contains(&flow.destination.ip()))
		{
			return false;
		}
		if !self.sni.is_empty() {
			let Some(sni) = flow.sni else {
				return false;
			};
			let normalized = normalize_sni(sni);
			if !self.sni.iter().any(|pattern| pattern.matches(&normalized)) {
				return false;
			}
		}
		if connection_phase {
			// A request-level deny rule must not deny the whole connection at
			// connection establishment; it is applied per request once traffic
			// is decrypted. Allow rules with HTTP constraints may authorize
			// connection setup so traffic can reach request-phase evaluation.
			if self.http.is_some() && self.action == PolicyAction::Deny {
				return false;
			}
			return true;
		}
		let Some(http) = &self.http else {
			if self.mode == RuleMode::TlsIntercept {
				let Some(req) = flow.http else {
					return false;
				};
				let Some(sni) = flow.sni else {
					return false;
				};
				let Some(authority) = req.authority.map(normalize_sni) else {
					return false;
				};
				return authority == normalize_sni(sni);
			}
			return true;
		};
		let Some(req) = flow.http else {
			return false;
		};
		if !http.methods.is_empty()
			&& !http
				.methods
				.iter()
				.any(|method| method == &req.method.to_ascii_uppercase())
		{
			return false;
		}
		if !http.path_prefixes.is_empty()
			&& !http
				.path_prefixes
				.iter()
				.any(|prefix| req.path.starts_with(prefix.as_str()))
		{
			return false;
		}
		let authority = req.authority.map(normalize_sni);
		if !http.authorities.is_empty() {
			let Some(authority) = authority.as_deref() else {
				return false;
			};
			if !http
				.authorities
				.iter()
				.any(|pattern| pattern.matches(authority))
			{
				return false;
			}
		} else if let Some(sni) = flow.sni {
			let Some(authority) = authority.as_deref() else {
				return false;
			};
			if authority != normalize_sni(sni) {
				return false;
			}
		} else {
			return false;
		}
		true
	}
}

impl CompiledPolicy {
	pub fn compile(doc: PolicyDocument, default_ttl: Duration) -> anyhow::Result<Self> {
		let ttl = if doc.ttl_seconds == 0 {
			default_ttl
		} else {
			Duration::from_secs(doc.ttl_seconds)
		};
		let mut rules = Vec::with_capacity(doc.rules.len());
		let mut seen_ids = HashSet::new();
		for (idx, rule) in doc.rules.into_iter().enumerate() {
			let id = if rule.id.is_empty() {
				format!("rule-{idx}")
			} else {
				rule.id
			};
			if !seen_ids.insert(id.clone()) {
				bail!("policy rule id {id:?} is duplicated");
			}
			if rule.ports.iter().any(|p| *p == 0) {
				bail!("policy rule {id:?}: port 0 is not valid");
			}
			let mut cidrs = Vec::with_capacity(rule.destination_cidrs.len());
			for cidr in &rule.destination_cidrs {
				cidrs.push(
					cidr
						.trim()
						.parse::<IpNet>()
						.with_context(|| format!("policy rule {id:?}: invalid CIDR {cidr:?}"))?,
				);
			}
			let mut sni = Vec::with_capacity(rule.sni.len());
			for pattern in &rule.sni {
				sni.push(
					SniPattern::parse(pattern).with_context(|| format!("policy rule {id:?}: {pattern:?}"))?,
				);
			}
			let has_http_fields =
				rule.http.is_some() || !rule.set_headers.is_empty() || !rule.credentials.is_empty();
			let mode = match rule.inspection {
				Some(Inspection::Passthrough) => {
					if rule.sni.is_empty() {
						bail!("policy rule {id:?}: passthrough inspection requires a non-empty sni");
					}
					if has_http_fields {
						bail!(
							"policy rule {id:?}: passthrough inspection does not allow http/setHeaders/credentials"
						);
					}
					RuleMode::Passthrough
				},
				Some(Inspection::TlsIntercept) => {
					if rule.sni.is_empty() {
						bail!("policy rule {id:?}: tlsIntercept inspection requires a non-empty sni");
					}
					RuleMode::TlsIntercept
				},
				Some(Inspection::Http) => {
					if !rule.sni.is_empty() {
						bail!("policy rule {id:?}: http inspection cannot be combined with sni");
					}
					if rule.destination_cidrs.is_empty() {
						bail!("policy rule {id:?}: http inspection requires destinationCidrs");
					}
					RuleMode::Http
				},
				None => {
					if !rule.sni.is_empty() {
						if has_http_fields {
							RuleMode::TlsIntercept
						} else {
							RuleMode::Passthrough
						}
					} else if has_http_fields {
						if rule.destination_cidrs.is_empty() {
							bail!("policy rule {id:?}: http inspection requires destinationCidrs");
						}
						RuleMode::Http
					} else {
						RuleMode::L4
					}
				},
			};
			if matches!(mode, RuleMode::TlsIntercept) && rule.protocols.contains(&Protocol::Udp) {
				bail!("policy rule {id:?}: tlsIntercept inspection requires TCP");
			}
			if matches!(mode, RuleMode::Http)
				&& (!rule.protocols.contains(&Protocol::Tcp) || rule.protocols.contains(&Protocol::Udp))
			{
				bail!("policy rule {id:?}: http inspection requires protocols: [tcp]");
			}
			let allow_upgrades = rule.http.as_ref().is_some_and(|http| http.allow_upgrades);
			let request_body = compile_body_match(
				&id,
				"request",
				rule.http.as_ref().and_then(|h| h.request_body.clone()),
			)?;
			let response_body = compile_body_match(
				&id,
				"response",
				rule.http.as_ref().and_then(|h| h.response_body.clone()),
			)?;
			let compiled_http = match rule.http {
				Some(http) => {
					let mut methods = Vec::with_capacity(http.methods.len());
					for method in http.methods {
						let method = method.trim().to_ascii_uppercase();
						if method.is_empty() {
							bail!("policy rule {id:?}: empty HTTP method");
						}
						methods.push(method);
					}
					let mut path_prefixes = Vec::with_capacity(http.path_prefixes.len());
					for prefix in http.path_prefixes {
						let prefix = prefix.trim().to_string();
						if !prefix.starts_with('/') {
							bail!("policy rule {id:?}: path prefix {prefix:?} must start with '/'");
						}
						path_prefixes.push(prefix);
					}
					let mut authorities = Vec::with_capacity(http.authorities.len());
					for pattern in &http.authorities {
						authorities.push(
							SniPattern::parse(pattern)
								.with_context(|| format!("policy rule {id:?}: authority {pattern:?}"))?,
						);
					}
					if matches!(mode, RuleMode::Http) && authorities.is_empty() {
						bail!("policy rule {id:?}: plaintext http inspection requires http.authorities");
					}
					Some(CompiledHttp {
						methods,
						path_prefixes,
						authorities,
					})
				},
				None => {
					if matches!(mode, RuleMode::Http) {
						bail!(
							"policy rule {id:?}: plaintext http inspection requires an http match with authorities"
						);
					}
					None
				},
			};
			let mut set_headers = Vec::with_capacity(rule.set_headers.len());
			for (name, value) in rule.set_headers {
				let header_name = HeaderName::from_bytes(name.trim().as_bytes())
					.with_context(|| format!("policy rule {id:?}: invalid header name {name:?}"))?;
				let header_value = HeaderValue::from_str(&value)
					.with_context(|| format!("policy rule {id:?}: invalid header value"))?;
				set_headers.push((header_name, header_value));
			}
			let mut credentials = Vec::with_capacity(rule.credentials.len());
			for credential in rule.credentials {
				let credential = credential.trim().to_string();
				if credential.is_empty() {
					bail!("policy rule {id:?}: credential name must not be empty");
				}
				credentials.push(credential);
			}
			rules.push(CompiledRule {
				id,
				action: rule.action,
				protocols: rule.protocols,
				ports: rule.ports,
				cidrs,
				sni,
				mode,
				http: compiled_http,
				effects: RuleEffects {
					set_headers,
					credentials,
					allow_upgrades,
					request_body,
					response_body,
				},
			});
		}
		if let Some(limit) = &doc.rate_limit {
			if let Some(burst) = limit.burst
				&& (!burst.is_finite() || burst <= 0.0)
			{
				bail!("policy rateLimit.burst must be a positive finite number");
			}
			for (name, rate) in [
				("tcpConnectionsPerSecond", limit.tcp_connections_per_second),
				("udpSessionsPerSecond", limit.udp_sessions_per_second),
				("httpRequestsPerSecond", limit.http_requests_per_second),
			] {
				if let Some(rate) = rate
					&& (!rate.is_finite() || rate <= 0.0)
				{
					bail!("policy rateLimit.{name} must be a positive finite number");
				}
			}
		}
		Ok(Self {
			policy_id: doc.policy_id,
			generation: doc.generation,
			ttl,
			default_action: doc.default_action,
			rules,
			rate_limit: doc.rate_limit,
		})
	}

	/// Evaluate at connection establishment (before HTTP request parsing).
	pub fn evaluate_connection(&self, flow: &FlowInfo<'_>) -> Decision {
		self.evaluate_with_phase(flow, true)
	}

	/// Evaluate including HTTP request constraints (request phase).
	pub fn evaluate(&self, flow: &FlowInfo<'_>) -> Decision {
		self.evaluate_with_phase(flow, false)
	}

	fn evaluate_with_phase(&self, flow: &FlowInfo<'_>, connection_phase: bool) -> Decision {
		let mut allow: Option<&CompiledRule> = None;
		for rule in &self.rules {
			if !rule.matches(flow, connection_phase) {
				continue;
			}
			match rule.action {
				PolicyAction::Deny => {
					return Decision::Deny {
						rule: Some(rule.id.clone()),
						reason: "matched deny rule".to_string(),
					};
				},
				PolicyAction::Allow => {
					if allow.is_none() {
						allow = Some(rule);
					}
				},
			}
		}
		if let Some(rule) = allow {
			let target = match rule.mode {
				RuleMode::L4 => DialTarget::Original(flow.destination),
				RuleMode::Passthrough => DialTarget::Sni {
					host: normalize_sni(flow.sni.unwrap_or_default()),
					port: flow.destination.port(),
				},
				RuleMode::TlsIntercept => DialTarget::TlsIntercept {
					host: normalize_sni(flow.sni.unwrap_or_default()),
					port: flow.destination.port(),
				},
				RuleMode::Http => DialTarget::HttpOriginal(flow.destination),
			};
			return Decision::Allow {
				rule: rule.id.clone(),
				target,
			};
		}
		match self.default_action {
			PolicyAction::Allow => Decision::Allow {
				rule: "default".to_string(),
				target: DialTarget::Original(flow.destination),
			},
			PolicyAction::Deny => Decision::Deny {
				rule: None,
				reason: "no matching rule (default deny)".to_string(),
			},
		}
	}

	pub fn rate_limit(&self) -> Option<&RateLimit> {
		self.rate_limit.as_ref()
	}

	pub fn rule_effects(&self, rule_id: &str) -> Option<&RuleEffects> {
		self
			.rules
			.iter()
			.find(|rule| rule.id == rule_id)
			.map(|rule| &rule.effects)
	}
}

#[derive(Clone)]
struct CachedPolicy {
	policy: Option<Arc<CompiledPolicy>>,
	expires_at: Instant,
}

/// Client for the standalone Sandswap policy service with fail-closed caching.
#[derive(Clone)]
pub struct PolicyClient {
	inner: Arc<PolicyClientInner>,
}

struct PolicyClientInner {
	http: reqwest::Client,
	url: String,
	token: Option<String>,
	default_ttl: Duration,
	negative_ttl: Duration,
	cache: RwLock<HashMap<PolicyRequest, CachedPolicy>>,
	inflight: Mutex<HashMap<PolicyRequest, Arc<Mutex<()>>>>,
}

impl PolicyClient {
	pub fn new(cfg: &EgressConfig) -> anyhow::Result<Self> {
		let http = reqwest::Client::builder()
			.timeout(cfg.policy_timeout)
			.build()
			.context("build policy HTTP client")?;
		let url = format!("{}/v1/policy", cfg.policy_url.trim_end_matches('/'));
		Ok(Self {
			inner: Arc::new(PolicyClientInner {
				http,
				url,
				token: cfg.policy_token.clone(),
				default_ttl: cfg.policy_cache_ttl,
				negative_ttl: cfg.policy_negative_cache_ttl,
				cache: RwLock::new(HashMap::new()),
				inflight: Mutex::new(HashMap::new()),
			}),
		})
	}

	/// Fetch the policy for an identity, using the cache when possible.
	///
	/// Returns `Ok(None)` for an unknown/denied identity (HTTP 404, negatively
	/// cached). Any transport/parse error is returned as `Err` and callers must
	/// fail closed.
	pub async fn policy_for(
		&self,
		identity: &SandswapIdentity,
	) -> anyhow::Result<Option<Arc<CompiledPolicy>>> {
		let request = PolicyRequest::from(identity);
		let now = Instant::now();
		if let Some(cached) = self.cached(&request, now).await {
			return Ok(cached);
		}
		let gate = {
			let mut inflight = self.inner.inflight.lock().await;
			inflight
				.entry(request.clone())
				.or_insert_with(|| Arc::new(Mutex::new(())))
				.clone()
		};
		let _guard = gate.lock().await;
		// Another task may have populated the cache while we waited.
		if let Some(cached) = self.cached(&request, Instant::now()).await {
			return Ok(cached);
		}
		let result = self.fetch(&request).await;
		{
			let mut inflight = self.inner.inflight.lock().await;
			inflight.remove(&request);
		}
		match result {
			Ok(cached) => {
				let mut cache = self.inner.cache.write().await;
				if cache.len() >= 100_000 {
					cache.retain(|_, entry| entry.expires_at > Instant::now());
				}
				cache.insert(request, cached.clone());
				Ok(cached.policy)
			},
			Err(e) => Err(e),
		}
	}

	async fn cached(
		&self,
		request: &PolicyRequest,
		now: Instant,
	) -> Option<Option<Arc<CompiledPolicy>>> {
		let cache = self.inner.cache.read().await;
		cache
			.get(request)
			.filter(|entry| entry.expires_at > now)
			.map(|entry| entry.policy.clone())
	}

	async fn fetch(&self, request: &PolicyRequest) -> anyhow::Result<CachedPolicy> {
		let body = serde_json::to_vec(request).context("encode policy request")?;
		let mut builder = self
			.inner
			.http
			.post(&self.inner.url)
			.header(reqwest::header::CONTENT_TYPE, "application/json")
			.body(body);
		if let Some(token) = &self.inner.token {
			builder = builder.bearer_auth(token);
		}
		let response = builder
			.send()
			.await
			.context("policy service request failed")?;
		let status = response.status();
		if status.as_u16() == 404 {
			return Ok(CachedPolicy {
				policy: None,
				expires_at: Instant::now() + self.inner.negative_ttl,
			});
		}
		if !status.is_success() {
			bail!("policy service returned HTTP {status}");
		}
		let bytes = response
			.bytes()
			.await
			.context("read policy service response")?;
		let doc: PolicyDocument =
			serde_json::from_slice(&bytes).context("decode policy service response")?;
		let compiled = CompiledPolicy::compile(doc, self.inner.default_ttl)
			.context("compile policy service response")?;
		let ttl = compiled.ttl;
		Ok(CachedPolicy {
			policy: Some(Arc::new(compiled)),
			expires_at: Instant::now() + ttl,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn policy(rules: Vec<serde_json::Value>) -> CompiledPolicy {
		let doc: PolicyDocument = serde_json::from_value(serde_json::json!({
			"policyId": "test",
			"rules": rules,
		}))
		.expect("policy document should deserialize");
		CompiledPolicy::compile(doc, Duration::from_secs(30)).expect("policy should compile")
	}

	fn flow(proto: Protocol, dst: &str, sni: Option<&str>) -> FlowInfo<'static> {
		// Leak only in tests to get a &'static str for the sni.
		let sni: Option<&'static str> = sni.map(|s| {
			let leaked: &'static mut str = Box::leak(s.to_string().into_boxed_str());
			&*leaked
		});
		FlowInfo {
			protocol: proto,
			destination: dst.parse().unwrap(),
			sni,
			http: None,
		}
	}

	#[test]
	fn matches_cidr_port_and_protocol() {
		let p = policy(vec![serde_json::json!({
			"id": "https",
			"action": "allow",
			"protocols": ["tcp"],
			"ports": [443],
			"destinationCidrs": ["203.0.113.0/24"]
		})]);
		assert!(matches!(
			p.evaluate(&flow(Protocol::Tcp, "203.0.113.5:443", None)),
			Decision::Allow {
				target: DialTarget::Original(_),
				..
			}
		));
		assert!(matches!(
			p.evaluate(&flow(Protocol::Tcp, "203.0.113.5:80", None)),
			Decision::Deny { .. }
		));
		assert!(matches!(
			p.evaluate(&flow(Protocol::Udp, "203.0.113.5:443", None)),
			Decision::Deny { .. }
		));
	}

	#[test]
	fn sni_passthrough_dials_resolved_hostname() {
		let p = policy(vec![serde_json::json!({
			"id": "openai",
			"action": "allow",
			"protocols": ["tcp"],
			"ports": [443],
			"sni": ["api.openai.com", "*.openai.com"]
		})]);
		let decision = p.evaluate(&flow(
			Protocol::Tcp,
			"198.51.100.1:443",
			Some("API.OpenAI.com."),
		));
		match decision {
			Decision::Allow {
				rule,
				target: DialTarget::Sni { host, port },
			} => {
				assert_eq!(rule, "openai");
				assert_eq!(host, "api.openai.com");
				assert_eq!(port, 443);
			},
			other => panic!("unexpected decision: {other:?}"),
		}
		// Wildcard matches subdomains but not the apex.
		assert!(matches!(
			p.evaluate(&flow(
				Protocol::Tcp,
				"198.51.100.1:443",
				Some("foo.openai.com")
			)),
			Decision::Allow { .. }
		));
		assert!(matches!(
			p.evaluate(&flow(Protocol::Tcp, "198.51.100.1:443", Some("openai.com"))),
			Decision::Deny { .. }
		));
		// SNI rules do not match UDP or missing SNI.
		assert!(matches!(
			p.evaluate(&flow(Protocol::Udp, "198.51.100.1:443", None)),
			Decision::Deny { .. }
		));
		assert!(matches!(
			p.evaluate(&flow(Protocol::Tcp, "198.51.100.1:443", None)),
			Decision::Deny { .. }
		));
	}

	#[test]
	fn deny_overrides_allow() {
		let p = policy(vec![
			serde_json::json!({
				"id": "allow-all",
				"action": "allow",
				"destinationCidrs": ["0.0.0.0/0"]
			}),
			serde_json::json!({
				"id": "deny-one",
				"action": "deny",
				"destinationCidrs": ["203.0.113.9/32"]
			}),
		]);
		assert!(matches!(
			p.evaluate(&flow(Protocol::Tcp, "203.0.113.9:443", None)),
			Decision::Deny { rule: Some(rule), .. } if rule == "deny-one"
		));
		assert!(matches!(
			p.evaluate(&flow(Protocol::Tcp, "203.0.113.10:443", None)),
			Decision::Allow { .. }
		));
	}

	#[test]
	fn invalid_rules_are_rejected() {
		let bad_cidr: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{"action": "allow", "destinationCidrs": ["not-a-cidr"]}]
		}))
		.unwrap();
		assert!(CompiledPolicy::compile(bad_cidr, Duration::from_secs(30)).is_err());

		let bad_sni: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{"action": "allow", "sni": ["*.*.example.com"]}]
		}))
		.unwrap();
		assert!(CompiledPolicy::compile(bad_sni, Duration::from_secs(30)).is_err());

		let bad_port: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{"action": "allow", "ports": [0]}]
		}))
		.unwrap();
		assert!(CompiledPolicy::compile(bad_port, Duration::from_secs(30)).is_err());
	}

	#[test]
	fn policy_request_serializes_camel_case() {
		let identity = SandswapIdentity {
			deployment: Some(42),
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: Some("sandfs-abcdef01".to_string()),
			epoch: Some(7),
		};
		let req = PolicyRequest::from(&identity);
		let json = serde_json::to_value(&req).unwrap();
		assert_eq!(json["agentId"], "agent-1b2c3d4e");
		assert_eq!(json["sandfsId"], "sandfs-abcdef01");
		assert_eq!(json["deployment"], 42);
		assert_eq!(json["epoch"], 7);
	}

	#[tokio::test]
	async fn policy_client_fetches_and_caches() {
		use std::sync::atomic::{AtomicUsize, Ordering};
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let hits = Arc::new(AtomicUsize::new(0));
		let hits_server = hits.clone();
		let server = tokio::spawn(async move {
			loop {
				let Ok((mut socket, _)) = listener.accept().await else {
					break;
				};
				let hits = hits_server.clone();
				tokio::spawn(async move {
					let mut buf = vec![0u8; 4096];
					let _ = socket.read(&mut buf).await;
					hits.fetch_add(1, Ordering::SeqCst);
					let body = serde_json::json!({
						"policyId": "test",
						"ttlSeconds": 60,
						"defaultAction": "deny",
						"rules": [{
							"id": "allow-dns",
							"action": "allow",
							"protocols": ["udp"],
							"ports": [53],
							"destinationCidrs": ["8.8.8.8/32"]
						}]
					})
					.to_string();
					let response = format!(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						body.len(),
						body
					);
					let _ = socket.write_all(response.as_bytes()).await;
				});
			}
		});
		let raw: crate::config::RawSandswapConfig = serde_json::from_value(serde_json::json!({
			"deployments": [{"prefix": "fd00::/48", "iidTemplate": "agent:32,epoch:32"}],
			"egress": {"policy": {"url": format!("http://{addr}")}}
		}))
		.unwrap();
		let egress = crate::SandswapConfig::parse(Some(raw))
			.unwrap()
			.egress
			.unwrap();
		let client = PolicyClient::new(&egress).unwrap();
		let identity = SandswapIdentity {
			deployment: None,
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: None,
			epoch: Some(1),
		};
		let first = client.policy_for(&identity).await.unwrap().unwrap();
		assert!(matches!(
			first.evaluate(&flow(Protocol::Udp, "8.8.8.8:53", None)),
			Decision::Allow { .. }
		));
		let second = client.policy_for(&identity).await.unwrap().unwrap();
		assert_eq!(first.policy_id, second.policy_id);
		assert_eq!(
			hits.load(Ordering::SeqCst),
			1,
			"second lookup should hit the cache"
		);
		server.abort();
	}

	#[test]
	fn tls_intercept_rule_matches_per_request_http_constraints() {
		let p = policy(vec![serde_json::json!({
			"id": "openai-mitm",
			"action": "allow",
			"protocols": ["tcp"],
			"ports": [443],
			"sni": ["api.openai.com"],
			"inspection": "tlsIntercept",
			"http": {
				"methods": ["POST"],
				"pathPrefixes": ["/v1/"],
				"authorities": ["api.openai.com"]
			},
			"setHeaders": {"X-Sandswap": "mitm"},
			"credentials": ["openai"]
		})]);
		let connection_flow = FlowInfo {
			protocol: Protocol::Tcp,
			destination: "198.51.100.1:443".parse().unwrap(),
			sni: Some("api.openai.com"),
			http: None,
		};
		match p.evaluate_connection(&connection_flow) {
			Decision::Allow {
				target: DialTarget::TlsIntercept { host, port },
				..
			} => {
				assert_eq!(host, "api.openai.com");
				assert_eq!(port, 443);
			},
			other => panic!("unexpected connection decision: {other:?}"),
		}

		let request_flow = FlowInfo {
			protocol: Protocol::Tcp,
			destination: "198.51.100.1:443".parse().unwrap(),
			sni: Some("api.openai.com"),
			http: Some(HttpFlow {
				method: "POST",
				path: "/v1/chat/completions",
				authority: Some("api.openai.com"),
			}),
		};
		let decision = p.evaluate(&request_flow);
		let Decision::Allow { rule, .. } = decision else {
			panic!("expected allow, got {decision:?}");
		};
		let effects = p.rule_effects(&rule).expect("effects");
		assert_eq!(effects.set_headers.len(), 1);
		assert_eq!(effects.credentials, vec!["openai".to_string()]);

		let wrong_method = FlowInfo {
			http: Some(HttpFlow {
				method: "GET",
				path: "/v1/chat/completions",
				authority: Some("api.openai.com"),
			}),
			..request_flow
		};
		assert!(matches!(p.evaluate(&wrong_method), Decision::Deny { .. }));

		let wrong_path = FlowInfo {
			http: Some(HttpFlow {
				method: "POST",
				path: "/v2/chat",
				authority: Some("api.openai.com"),
			}),
			..request_flow
		};
		assert!(matches!(p.evaluate(&wrong_path), Decision::Deny { .. }));

		let wrong_authority = FlowInfo {
			http: Some(HttpFlow {
				method: "POST",
				path: "/v1/chat/completions",
				authority: Some("evil.example.com"),
			}),
			..request_flow
		};
		assert!(matches!(
			p.evaluate(&wrong_authority),
			Decision::Deny { .. }
		));
	}

	#[test]
	fn tls_intercept_defaults_authority_to_sni() {
		let p = policy(vec![serde_json::json!({
			"id": "sni-default-authority",
			"action": "allow",
			"protocols": ["tcp"],
			"ports": [443],
			"sni": ["api.example.com"],
			"inspection": "tlsIntercept"
		})]);
		let base = FlowInfo {
			protocol: Protocol::Tcp,
			destination: "198.51.100.1:443".parse().unwrap(),
			sni: Some("api.example.com"),
			http: Some(HttpFlow {
				method: "GET",
				path: "/",
				authority: Some("api.example.com"),
			}),
		};
		assert!(matches!(p.evaluate(&base), Decision::Allow { .. }));
		let spoofed = FlowInfo {
			http: Some(HttpFlow {
				method: "GET",
				path: "/",
				authority: Some("evil.example.com"),
			}),
			..base
		};
		assert!(matches!(p.evaluate(&spoofed), Decision::Deny { .. }));
	}

	#[test]
	fn plaintext_http_inspection_rules_are_validated() {
		let missing_cidr: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [80],
				"inspection": "http",
				"http": {"authorities": ["example.com"]}
			}]
		}))
		.unwrap();
		assert!(CompiledPolicy::compile(missing_cidr, Duration::from_secs(30)).is_err());

		let missing_authorities: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [80],
				"destinationCidrs": ["203.0.113.0/24"],
				"inspection": "http",
				"http": {"pathPrefixes": ["/public/"]}
			}]
		}))
		.unwrap();
		assert!(CompiledPolicy::compile(missing_authorities, Duration::from_secs(30)).is_err());

		let wrong_protocol: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"action": "allow",
				"protocols": ["udp"],
				"ports": [80],
				"destinationCidrs": ["203.0.113.0/24"],
				"inspection": "http",
				"http": {"authorities": ["example.com"]}
			}]
		}))
		.unwrap();
		assert!(CompiledPolicy::compile(wrong_protocol, Duration::from_secs(30)).is_err());

		let passthrough_effects: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [443],
				"sni": ["example.com"],
				"setHeaders": {"X-Test": "1"}
			}]
		}))
		.unwrap();
		// HTTP fields on an SNI rule default to tlsIntercept, so this is valid.
		assert!(CompiledPolicy::compile(passthrough_effects, Duration::from_secs(30)).is_ok());

		let explicit_passthrough_effects: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [443],
				"sni": ["example.com"],
				"inspection": "passthrough",
				"setHeaders": {"X-Test": "1"}
			}]
		}))
		.unwrap();
		assert!(
			CompiledPolicy::compile(explicit_passthrough_effects, Duration::from_secs(30)).is_err()
		);
	}

	#[test]
	fn http_deny_rule_does_not_deny_connection_setup() {
		let p = policy(vec![
			serde_json::json!({
				"id": "allow-mitm",
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [443],
				"sni": ["example.com"],
				"inspection": "tlsIntercept"
			}),
			serde_json::json!({
				"id": "deny-admin",
				"action": "deny",
				"protocols": ["tcp"],
				"ports": [443],
				"sni": ["example.com"],
				"inspection": "tlsIntercept",
				"http": {"pathPrefixes": ["/admin"]}
			}),
		]);
		let connection_flow = FlowInfo {
			protocol: Protocol::Tcp,
			destination: "198.51.100.1:443".parse().unwrap(),
			sni: Some("example.com"),
			http: None,
		};
		assert!(matches!(
			p.evaluate_connection(&connection_flow),
			Decision::Allow {
				target: DialTarget::TlsIntercept { .. },
				..
			}
		));
		let admin = FlowInfo {
			http: Some(HttpFlow {
				method: "GET",
				path: "/admin/x",
				authority: Some("example.com"),
			}),
			..connection_flow
		};
		assert!(matches!(p.evaluate(&admin), Decision::Deny { .. }));
		let ok = FlowInfo {
			http: Some(HttpFlow {
				method: "GET",
				path: "/public",
				authority: Some("example.com"),
			}),
			..connection_flow
		};
		assert!(matches!(p.evaluate(&ok), Decision::Allow { .. }));
	}
}
