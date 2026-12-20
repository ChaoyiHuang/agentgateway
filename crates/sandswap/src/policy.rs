//! Dynamic egress policy model, evaluation and policy-service client.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use ipnet::IpNet;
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
}

impl Default for PolicyDocument {
	fn default() -> Self {
		Self {
			policy_id: String::new(),
			generation: None,
			ttl_seconds: 0,
			default_action: PolicyAction::Deny,
			rules: Vec::new(),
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

/// One policy rule. Deny rules override allow rules.
///
/// A rule with `sni` set is a TLS SNI passthrough rule: it matches only when
/// the connection carries a matching SNI, and the gateway dials the resolved
/// SNI hostname rather than the client-chosen destination IP.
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
}

/// Information about one flow used for policy evaluation.
#[derive(Debug, Clone, Copy)]
pub struct FlowInfo<'a> {
	pub protocol: Protocol,
	/// Original destination chosen by the sandbox.
	pub destination: SocketAddr,
	/// TLS SNI, when TCP and sniffed.
	pub sni: Option<&'a str>,
}

/// Where an allowed flow should be dialed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialTarget {
	/// Dial the original destination socket address.
	Original(SocketAddr),
	/// Dial the resolved SNI hostname at `port`.
	Sni { host: String, port: u16 },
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
}

#[derive(Debug, Clone)]
struct CompiledRule {
	id: String,
	action: PolicyAction,
	protocols: Vec<Protocol>,
	ports: Vec<u16>,
	cidrs: Vec<IpNet>,
	sni: Vec<SniPattern>,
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

impl CompiledRule {
	fn matches(&self, flow: &FlowInfo<'_>) -> bool {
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
		for (idx, rule) in doc.rules.into_iter().enumerate() {
			let id = if rule.id.is_empty() {
				format!("rule-{idx}")
			} else {
				rule.id
			};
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
			rules.push(CompiledRule {
				id,
				action: rule.action,
				protocols: rule.protocols,
				ports: rule.ports,
				cidrs,
				sni,
			});
		}
		Ok(Self {
			policy_id: doc.policy_id,
			generation: doc.generation,
			ttl,
			default_action: doc.default_action,
			rules,
		})
	}

	pub fn evaluate(&self, flow: &FlowInfo<'_>) -> Decision {
		let mut allow: Option<&CompiledRule> = None;
		for rule in &self.rules {
			if !rule.matches(flow) {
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
			let target = if !rule.sni.is_empty() {
				let host = normalize_sni(flow.sni.unwrap_or_default());
				DialTarget::Sni {
					host,
					port: flow.destination.port(),
				}
			} else {
				DialTarget::Original(flow.destination)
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
}
