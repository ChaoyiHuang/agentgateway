//! Sandswap configuration: identity deployments and the egress runtime settings.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use http::header::{HeaderName, HeaderValue};
use ipnet::{IpNet, Ipv6Net};

use crate::identity::{IidTemplate, SandswapConfig, SandswapDeployment};

/// Raw `config.sandswap` section.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawSandswapConfig {
	/// Sandswap deployments whose egress source addresses carry identity in the IPv6 IID.
	#[serde(default)]
	pub deployments: Vec<RawSandswapDeployment>,
	/// Sandswap egress data plane configuration (transparent IPv6 interception).
	#[serde(default)]
	pub egress: Option<RawSandswapEgress>,
}

/// One Sandswap deployment: the site prefix and IID template its hosts stamp.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawSandswapDeployment {
	/// Optional human-readable deployment name for diagnostics.
	#[serde(default)]
	pub name: Option<String>,
	/// IPv6 site prefix containing sandbox source addresses, e.g. `fd00:5341:4e01::/48`.
	pub prefix: String,
	/// IID layout, using sandlot's `-iid-template` grammar (e.g. `agent:32,sandfs:32`).
	pub iid_template: String,
}

/// Raw `config.sandswap.egress` section.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawSandswapEgress {
	/// Enable the egress data plane. Defaults to true when this section is present.
	#[serde(default)]
	pub enabled: Option<bool>,
	/// TCP transparent listener port; 0 disables TCP interception. Defaults to 15080.
	#[serde(default)]
	pub tcp_port: Option<u16>,
	/// UDP (QUIC, DNS) transparent listener port; 0 disables UDP interception. Defaults to 15081.
	#[serde(default)]
	pub udp_port: Option<u16>,
	/// Dynamic policy service settings.
	#[serde(default)]
	pub policy: Option<RawSandswapPolicy>,
	/// Additional destination CIDRs that are always denied, beyond the built-in
	/// metadata / loopback / link-local block list.
	#[serde(default)]
	pub extra_blocked_cidrs: Vec<String>,
	/// Maximum time to wait for a TLS ClientHello before treating SNI as unknown, in ms. Default 3000.
	#[serde(default)]
	pub sni_sniff_timeout_ms: Option<u64>,
	/// Maximum time to establish an upstream TCP connection, in ms. Default 10000.
	#[serde(default)]
	pub connect_timeout_ms: Option<u64>,
	/// Maximum concurrent TCP connections. Default 10000.
	#[serde(default)]
	pub max_connections: Option<usize>,
	/// UDP session idle timeout in ms. Default 60000.
	#[serde(default)]
	pub udp_session_idle_timeout_ms: Option<u64>,
	/// Optional Prometheus metrics HTTP port serving `/metrics` on `[::]:port`. 0/absent disables.
	#[serde(default)]
	pub metrics_port: Option<u16>,
	/// Emit structured audit log events at info level for egress decisions. Default false.
	#[serde(default)]
	pub audit_log: Option<bool>,
	/// Grace period to let active TCP connections finish on drain, in ms. Default 5000.
	#[serde(default)]
	pub drain_timeout_ms: Option<u64>,
	/// When non-empty, port 53 (TCP/UDP) is only allowed to these DNS server IPs.
	#[serde(default)]
	pub dns_servers: Vec<String>,
	/// HTTPS interception (MITM) certificate authority settings.
	#[serde(default)]
	pub mitm: Option<RawSandswapMitm>,
	/// Credentials that policy rules may inject into intercepted HTTP requests, keyed by name.
	#[serde(default)]
	pub credentials: HashMap<String, RawSandswapCredential>,
}

/// Raw HTTPS interception (MITM) settings.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawSandswapMitm {
	/// Enable HTTPS interception. Defaults to true when this section is present.
	#[serde(default)]
	pub enabled: Option<bool>,
	/// PEM file containing the MITM CA certificate (public certificate only).
	pub ca_cert_file: String,
	/// PEM file containing the MITM CA private key.
	pub ca_key_file: String,
	/// Leaf certificate TTL in seconds. Default 3600.
	#[serde(default)]
	pub leaf_ttl_seconds: Option<u64>,
	/// Maximum number of cached leaf certificates. Default 1024.
	#[serde(default)]
	pub cache_capacity: Option<usize>,
	/// Optional PEM file with additional upstream TLS root certificates
	/// (private CAs) trusted when connecting to intercepted origins.
	#[serde(default)]
	pub upstream_ca_cert_file: Option<String>,
	/// Optional PEM client certificate presented to intercepted upstream origins.
	#[serde(default)]
	pub client_cert_file: Option<String>,
	/// Optional PEM client private key matching `clientCertFile`.
	#[serde(default)]
	pub client_key_file: Option<String>,
}

/// Raw credential definition for policy-driven header injection.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawSandswapCredential {
	/// Request header name to set/replace, e.g. `Authorization`.
	pub header: String,
	/// Optional prefix, e.g. `"Bearer "`.
	#[serde(default)]
	pub prefix: Option<String>,
	/// Literal secret value (prefer `env` in production).
	#[serde(default)]
	pub value: Option<String>,
	/// Environment variable holding the secret value.
	#[serde(default)]
	pub env: Option<String>,
}

/// Raw dynamic policy service settings.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawSandswapPolicy {
	/// Base URL of the policy service, e.g. `http://sandswap-policyd:18080`.
	pub url: String,
	/// Optional bearer token sent as `Authorization: Bearer <token>`.
	#[serde(default)]
	pub token: Option<String>,
	/// Policy fetch timeout in ms. Default 2000.
	#[serde(default)]
	pub timeout_ms: Option<u64>,
	/// Default cache TTL when the policy omits `ttlSeconds`, in seconds. Default 30.
	#[serde(default)]
	pub cache_ttl_seconds: Option<u64>,
	/// Negative cache TTL for denied/unknown identities or HTTP 404, in seconds. Default 5.
	#[serde(default)]
	pub negative_cache_ttl_seconds: Option<u64>,
}

/// Parsed egress runtime configuration.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressConfig {
	pub tcp_port: u16,
	pub udp_port: u16,
	pub policy_url: String,
	#[serde(skip)]
	pub policy_token: Option<String>,
	#[serde(skip)]
	pub policy_timeout: Duration,
	#[serde(skip)]
	pub policy_cache_ttl: Duration,
	#[serde(skip)]
	pub policy_negative_cache_ttl: Duration,
	#[serde(skip)]
	pub blocked_cidrs: Vec<IpNet>,
	#[serde(skip)]
	pub sni_sniff_timeout: Duration,
	#[serde(skip)]
	pub connect_timeout: Duration,
	pub max_connections: usize,
	#[serde(skip)]
	pub udp_session_idle_timeout: Duration,
	pub metrics_port: Option<u16>,
	pub audit_log: bool,
	pub dns_servers: Vec<IpAddr>,
	#[serde(skip)]
	pub drain_timeout: Duration,
	#[serde(skip)]
	pub mitm: Option<MitmConfig>,
	#[serde(skip)]
	pub credentials: HashMap<String, CredentialConfig>,
}

/// Parsed MITM configuration.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmConfig {
	pub ca_cert_file: PathBuf,
	pub ca_key_file: PathBuf,
	#[serde(skip)]
	pub leaf_ttl: Duration,
	pub cache_capacity: usize,
	pub upstream_ca_cert_file: Option<PathBuf>,
	pub client_cert_file: Option<PathBuf>,
	pub client_key_file: Option<PathBuf>,
}

/// Parsed credential header injection setting.
#[derive(Debug, Clone)]
pub struct CredentialConfig {
	pub header: HeaderName,
	pub value: HeaderValue,
}

impl SandswapConfig {
	pub fn parse(raw: Option<RawSandswapConfig>) -> anyhow::Result<Self> {
		let raw = raw.unwrap_or_default();
		let mut deployments = Vec::with_capacity(raw.deployments.len());
		for (idx, deployment) in raw.deployments.into_iter().enumerate() {
			let prefix_str = deployment.prefix.trim();
			let prefix = Ipv6Net::from_str(prefix_str).with_context(|| {
				format!("config.sandswap.deployments[{idx}].prefix: invalid IPv6 CIDR {prefix_str:?}")
			})?;
			if prefix.prefix_len() > 64 {
				bail!(
					"config.sandswap.deployments[{idx}].prefix: prefix length must be at most /64 (the low 64 bits hold the IID)"
				);
			}
			let template_str = deployment.iid_template.trim();
			let template = IidTemplate::parse(template_str)
				.map_err(|e| anyhow!("config.sandswap.deployments[{idx}].iidTemplate: {e}"))?;
			let name = deployment
				.name
				.map(|name| name.trim().to_string())
				.filter(|name| !name.is_empty());
			deployments.push(SandswapDeployment {
				name,
				prefix,
				iid_template: template_str.to_string(),
				template,
			});
		}
		let egress = match raw.egress {
			None => None,
			Some(egress) if !egress.enabled.unwrap_or(true) => None,
			Some(egress) => Some(EgressConfig::parse(egress, &deployments)?),
		};
		Ok(Self {
			deployments,
			egress,
		})
	}
}

impl EgressConfig {
	fn parse(raw: RawSandswapEgress, deployments: &[SandswapDeployment]) -> anyhow::Result<Self> {
		if deployments.is_empty() {
			bail!("config.sandswap.egress requires at least one config.sandswap.deployments entry");
		}
		let tcp_port = raw.tcp_port.unwrap_or(15080);
		let udp_port = raw.udp_port.unwrap_or(15081);
		if tcp_port == 0 && udp_port == 0 {
			bail!("config.sandswap.egress: tcpPort and udpPort cannot both be 0");
		}
		let policy = raw.policy.ok_or_else(|| {
			anyhow!("config.sandswap.egress.policy is required (dynamic policy service URL)")
		})?;
		let url = policy.url.trim().to_string();
		let parsed_url = reqwest::Url::parse(&url)
			.with_context(|| format!("config.sandswap.egress.policy.url: invalid URL {url:?}"))?;
		if !matches!(parsed_url.scheme(), "http" | "https") {
			bail!(
				"config.sandswap.egress.policy.url: unsupported scheme {:?} (want http or https)",
				parsed_url.scheme()
			);
		}
		let policy_token = policy
			.token
			.map(|token| token.trim().to_string())
			.filter(|token| !token.is_empty());

		let mut blocked_cidrs = default_blocked_cidrs();
		for (idx, cidr) in raw.extra_blocked_cidrs.iter().enumerate() {
			let cidr = cidr.trim();
			let parsed = IpNet::from_str(cidr).with_context(|| {
				format!("config.sandswap.egress.extraBlockedCidrs[{idx}]: invalid CIDR {cidr:?}")
			})?;
			if !blocked_cidrs.contains(&parsed) {
				blocked_cidrs.push(parsed);
			}
		}

		let mitm = match raw.mitm {
			Some(mitm) if !mitm.enabled.unwrap_or(true) => None,
			Some(mitm) => {
				let ca_cert_file = mitm.ca_cert_file.trim();
				let ca_key_file = mitm.ca_key_file.trim();
				if ca_cert_file.is_empty() || ca_key_file.is_empty() {
					bail!("config.sandswap.egress.mitm: caCertFile and caKeyFile must not be empty");
				}
				let has_client_cert = mitm
					.client_cert_file
					.as_deref()
					.map(str::trim)
					.is_some_and(|v| !v.is_empty());
				let has_client_key = mitm
					.client_key_file
					.as_deref()
					.map(str::trim)
					.is_some_and(|v| !v.is_empty());
				if has_client_cert != has_client_key {
					bail!(
						"config.sandswap.egress.mitm: clientCertFile and clientKeyFile must be set together"
					);
				}
				Some(MitmConfig {
					ca_cert_file: PathBuf::from(ca_cert_file),
					ca_key_file: PathBuf::from(ca_key_file),
					leaf_ttl: seconds(
						"config.sandswap.egress.mitm.leafTtlSeconds",
						mitm.leaf_ttl_seconds,
						3600,
					)?,
					cache_capacity: mitm.cache_capacity.unwrap_or(1024).max(1),
					upstream_ca_cert_file: mitm
						.upstream_ca_cert_file
						.map(|path| path.trim().to_string())
						.filter(|path| !path.is_empty())
						.map(PathBuf::from),
					client_cert_file: mitm
						.client_cert_file
						.map(|path| path.trim().to_string())
						.filter(|path| !path.is_empty())
						.map(PathBuf::from),
					client_key_file: mitm
						.client_key_file
						.map(|path| path.trim().to_string())
						.filter(|path| !path.is_empty())
						.map(PathBuf::from),
				})
			},
			None => None,
		};
		let mut dns_servers = Vec::new();
		for (idx, server) in raw.dns_servers.iter().enumerate() {
			let server = server.trim();
			let parsed = server.parse::<IpAddr>().with_context(|| {
				format!("config.sandswap.egress.dnsServers[{idx}]: invalid IP address {server:?}")
			})?;
			if !dns_servers.contains(&parsed) {
				dns_servers.push(parsed);
			}
		}
		let drain_timeout = Duration::from_millis(raw.drain_timeout_ms.unwrap_or(5000));
		let mut credentials = HashMap::new();
		for (name, raw_credential) in raw.credentials {
			let name = name.trim().to_string();
			if name.is_empty() {
				bail!("config.sandswap.egress.credentials: name must not be empty");
			}
			let header = HeaderName::from_bytes(raw_credential.header.trim().as_bytes())
				.with_context(|| format!("credential {name:?}: invalid header"))?;
			let secret = match (raw_credential.value, raw_credential.env) {
				(Some(value), None) => value,
				(None, Some(env)) => {
					let env = env.trim();
					if env.is_empty() {
						bail!("credential {name:?}: env must not be empty");
					}
					std::env::var(env).with_context(|| {
						format!("credential {name:?}: environment variable {env:?} is not set")
					})?
				},
				(Some(_), Some(_)) => {
					bail!("credential {name:?}: set exactly one of value or env")
				},
				(None, None) => bail!("credential {name:?}: one of value or env is required"),
			};
			let full = format!("{}{secret}", raw_credential.prefix.unwrap_or_default());
			let mut value = HeaderValue::from_str(&full)
				.with_context(|| format!("credential {name:?}: invalid header value"))?;
			value.set_sensitive(true);
			credentials.insert(name, CredentialConfig { header, value });
		}

		Ok(Self {
			tcp_port,
			udp_port,
			policy_url: url,
			policy_token,
			policy_timeout: millis(
				"config.sandswap.egress.policy.timeoutMs",
				policy.timeout_ms,
				2000,
			)?,
			policy_cache_ttl: seconds(
				"config.sandswap.egress.policy.cacheTtlSeconds",
				policy.cache_ttl_seconds,
				30,
			)?,
			policy_negative_cache_ttl: seconds(
				"config.sandswap.egress.policy.negativeCacheTtlSeconds",
				policy.negative_cache_ttl_seconds,
				5,
			)?,
			blocked_cidrs,
			sni_sniff_timeout: millis(
				"config.sandswap.egress.sniSniffTimeoutMs",
				raw.sni_sniff_timeout_ms,
				3000,
			)?,
			connect_timeout: millis(
				"config.sandswap.egress.connectTimeoutMs",
				raw.connect_timeout_ms,
				10000,
			)?,
			max_connections: raw.max_connections.unwrap_or(10000).max(1),
			udp_session_idle_timeout: millis(
				"config.sandswap.egress.udpSessionIdleTimeoutMs",
				raw.udp_session_idle_timeout_ms,
				60000,
			)?,
			metrics_port: raw.metrics_port.filter(|port| *port != 0),
			audit_log: raw.audit_log.unwrap_or(false),
			dns_servers,
			drain_timeout,
			mitm,
			credentials,
		})
	}
}

fn millis(field: &str, value: Option<u64>, default: u64) -> anyhow::Result<Duration> {
	let value = value.unwrap_or(default);
	if value == 0 {
		bail!("{field} must be greater than 0");
	}
	Ok(Duration::from_millis(value))
}

fn seconds(field: &str, value: Option<u64>, default: u64) -> anyhow::Result<Duration> {
	let value = value.unwrap_or(default);
	if value == 0 {
		bail!("{field} must be greater than 0");
	}
	Ok(Duration::from_secs(value))
}

/// Destination ranges that are always denied regardless of policy: loopback,
/// link-local, cloud metadata endpoints, multicast and unspecified addresses.
pub fn default_blocked_cidrs() -> Vec<IpNet> {
	[
		"0.0.0.0/8",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"100.100.100.200/32",
		"169.254.170.2/32",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
		"::/128",
		"::1/128",
		"fe80::/10",
		"ff00::/8",
		"fd00:ec2::254/128",
		"fd00:ec2::23/128",
		"fd20:ce::254/128",
	]
	.into_iter()
	.map(|cidr| {
		cidr
			.parse::<IpNet>()
			.expect("built-in blocked CIDR is valid")
	})
	.collect()
}

/// Whether `ip` falls into a blocked CIDR.
pub fn is_blocked(blocked: &[IpNet], ip: std::net::IpAddr) -> bool {
	blocked.iter().any(|cidr| cidr.contains(&ip))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_egress_config() {
		let raw: RawSandswapConfig = serde_json::from_value(serde_json::json!({
			"deployments": [{
				"name": "prod",
				"prefix": "fd00:5341:4e01::/48",
				"iidTemplate": "agent:32,sandfs:32"
			}],
			"egress": {
				"policy": {"url": "http://127.0.0.1:18080", "token": "secret"},
				"extraBlockedCidrs": ["10.0.0.0/8", "203.0.113.0/24"]
			}
		}))
		.expect("raw config should parse");
		let cfg = SandswapConfig::parse(Some(raw)).expect("config should parse");
		let egress = cfg.egress.expect("egress config");
		assert_eq!(egress.tcp_port, 15080);
		assert_eq!(egress.udp_port, 15081);
		assert_eq!(egress.policy_url, "http://127.0.0.1:18080");
		assert_eq!(egress.policy_token.as_deref(), Some("secret"));
		assert!(is_blocked(
			&egress.blocked_cidrs,
			"169.254.169.254".parse().unwrap()
		));
		assert!(is_blocked(
			&egress.blocked_cidrs,
			"10.1.2.3".parse().unwrap()
		));
		assert!(!is_blocked(
			&egress.blocked_cidrs,
			"8.8.8.8".parse().unwrap()
		));
	}

	#[test]
	fn rejects_invalid_egress_config() {
		let raw: RawSandswapConfig = serde_json::from_value(serde_json::json!({
			"deployments": [],
			"egress": {"policy": {"url": "http://127.0.0.1:18080"}}
		}))
		.expect("raw config should parse");
		assert!(SandswapConfig::parse(Some(raw)).is_err());

		let raw: RawSandswapConfig = serde_json::from_value(serde_json::json!({
			"deployments": [{"prefix": "fd00::/48", "iidTemplate": "agent:32,epoch:32"}],
			"egress": {"policy": {"url": "ftp://bad"}}
		}))
		.expect("raw config should parse");
		assert!(SandswapConfig::parse(Some(raw)).is_err());

		let raw: RawSandswapConfig = serde_json::from_value(serde_json::json!({
			"deployments": [{"prefix": "fd00::/48", "iidTemplate": "agent:32,epoch:32"}],
			"egress": {"extraBlockedCidrs": ["not-a-cidr"], "policy": {"url": "http://x"}}
		}))
		.expect("raw config should parse");
		assert!(SandswapConfig::parse(Some(raw)).is_err());
	}

	#[test]
	fn disabled_egress_is_none() {
		let raw: RawSandswapConfig = serde_json::from_value(serde_json::json!({
			"deployments": [{"prefix": "fd00::/48", "iidTemplate": "agent:32,epoch:32"}],
			"egress": {"enabled": false}
		}))
		.expect("raw config should parse");
		let cfg = SandswapConfig::parse(Some(raw)).expect("config should parse");
		assert!(cfg.egress.is_none());
	}
}
