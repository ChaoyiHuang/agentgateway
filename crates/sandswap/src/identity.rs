//! Sandswap IPv6 egress identity support.
//!
//! Sandswap's routed-IPv6 egress backend stamps the sandbox's egress identity
//! into the low 64 bits (the IPv6 interface identifier) of the packet's source
//! address at mount time. The layout of those 64 bits is declared by an IID
//! template, using the same grammar as sandlot's `-iid-template` flag:
//!
//! ```text
//! agent:32,sandfs:32
//! deployment:16=42,agent:32,epoch:16
//! sandfs:32,rand:32
//! ```
//!
//! Fields are laid out most-significant first and must total exactly 64 bits.
//! `agent` and `sandfs` carry the identifier's 32-bit hex suffix verbatim and
//! must be exactly 32 bits wide; `epoch` and `rand` may take any width;
//! `deployment` is an operator-assigned constant value that must match the
//! decoded bits.

use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, bail};
use ipnet::Ipv6Net;

use crate::config::EgressConfig;

/// Identity decoded from a sandbox source IPv6 address's IID.
///
/// Which fields are present depends on the deployment's IID template: a
/// layout may carry `agent`, `sandfs`, both, or neither, optionally with
/// `epoch` and/or `deployment`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, cel::DynamicType)]
#[serde(rename_all = "camelCase")]
#[dynamic(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SandswapIdentity {
	/// Operator-assigned deployment number when the template has a `deployment` field.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub deployment: Option<u64>,
	/// Full agent id (`agent-<8 hex>`) when the template has an `agent` field.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub agent_id: Option<String>,
	/// Full SandFS id (`sandfs-<8 hex>`) when the template has a `sandfs` field.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub sandfs_id: Option<String>,
	/// Low bits of the mount epoch when the template has an `epoch` field.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub epoch: Option<u64>,
}

/// Parsed, validated Sandswap configuration stored in `Config`.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SandswapConfig {
	#[serde(default)]
	pub deployments: Vec<SandswapDeployment>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub egress: Option<EgressConfig>,
}

/// Parsed deployment entry.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SandswapDeployment {
	pub name: Option<String>,
	pub prefix: Ipv6Net,
	pub iid_template: String,
	#[serde(skip)]
	pub(crate) template: IidTemplate,
}

impl SandswapIdentity {
	/// Stable key for per-identity state such as rate-limit buckets.
	pub fn rate_key(&self) -> String {
		format!(
			"{}|{}|{}|{}",
			self
				.deployment
				.map(|value| value.to_string())
				.unwrap_or_default(),
			self.agent_id.as_deref().unwrap_or(""),
			self.sandfs_id.as_deref().unwrap_or(""),
			self
				.epoch
				.map(|value| value.to_string())
				.unwrap_or_default()
		)
	}
}

impl SandswapConfig {
	/// Resolve the Sandswap identity carried by a source IP address, if any.
	///
	/// Returns `None` when the address is not in any configured deployment
	/// prefix, when it has an all-zero IID (the boot IID), or when its
	/// deployment bits do not match the configured template value. When
	/// multiple deployments share a prefix with different templates (for
	/// example distinguished by `deployment=...`), deployments are tried in
	/// configuration order and the first matching one wins.
	pub fn identify(&self, addr: IpAddr) -> Option<SandswapIdentity> {
		let IpAddr::V6(addr) = addr else {
			return None;
		};
		let iid = iid_of(addr);
		// The all-zero IID is the guest's boot IID, not an identity.
		if iid == 0 {
			return None;
		}
		for deployment in &self.deployments {
			if deployment.prefix.contains(&addr)
				&& let Some(identity) = deployment.identify(iid)
			{
				return Some(identity);
			}
		}
		None
	}
}

impl SandswapDeployment {
	fn identify(&self, iid: u64) -> Option<SandswapIdentity> {
		let decoded = self.template.decode(iid)?;
		Some(SandswapIdentity {
			deployment: decoded.deployment,
			agent_id: decoded.agent.map(|v| format!("agent-{v:08x}")),
			sandfs_id: decoded.sandfs.map(|v| format!("sandfs-{v:08x}")),
			epoch: decoded.epoch,
		})
	}
}

fn iid_of(addr: Ipv6Addr) -> u64 {
	let octets = addr.octets();
	u64::from_be_bytes(octets[8..16].try_into().expect("slice is 8 bytes"))
}

const IID_BITS: u32 = 64;
const ID_FIELD_BITS: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IidFieldName {
	Agent,
	Sandfs,
	Epoch,
	Rand,
	Deployment,
}

impl IidFieldName {
	fn parse(name: &str) -> Option<Self> {
		match name {
			"agent" => Some(Self::Agent),
			"sandfs" => Some(Self::Sandfs),
			"epoch" => Some(Self::Epoch),
			"rand" => Some(Self::Rand),
			"deployment" => Some(Self::Deployment),
			_ => None,
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IidField {
	name: IidFieldName,
	bits: u32,
	/// Only used by `deployment`: the operator-assigned value encoded in the template.
	value: u64,
}

/// Compiled IID template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IidTemplate {
	fields: Vec<IidField>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct DecodedIid {
	agent: Option<u32>,
	sandfs: Option<u32>,
	epoch: Option<u64>,
	deployment: Option<u64>,
}

impl IidTemplate {
	/// Parse and validate a template using the same grammar and constraints
	/// as sandlot's `ParseIIDTemplate`.
	pub(crate) fn parse(input: &str) -> anyhow::Result<Self> {
		if input.trim().is_empty() {
			bail!("iid template: empty");
		}
		let mut fields = Vec::new();
		let mut total_bits: u32 = 0;
		for part in input.split(',') {
			let part = part.trim();
			if part.is_empty() {
				bail!("iid template {input:?}: empty field");
			}
			let (name_bits, value_str) = match part.split_once('=') {
				Some((name_bits, value)) => (name_bits.trim(), Some(value.trim())),
				None => (part, None),
			};
			let (name_str, bits_str) = name_bits
				.split_once(':')
				.ok_or_else(|| anyhow!("iid template {input:?}: field {part:?} must be name:bits"))?;
			let name_str = name_str.trim().to_ascii_lowercase();
			let name = IidFieldName::parse(&name_str).ok_or_else(|| {
				anyhow!(
					"iid template {input:?}: unknown field {name_str:?} (want agent|sandfs|epoch|rand|deployment)"
				)
			})?;
			let bits: u32 = bits_str
				.trim()
				.parse()
				.map_err(|_| anyhow!("iid template {input:?}: field {part:?} bad bit count"))?;
			if bits > IID_BITS {
				bail!("iid template {input:?}: field {part:?} bit count {bits} exceeds {IID_BITS}");
			}
			// Identity fields carry the id's 32-bit suffix verbatim, so they
			// must be full width; narrower fields collide at birthday bounds.
			if matches!(name, IidFieldName::Agent | IidFieldName::Sandfs) && bits != ID_FIELD_BITS {
				bail!("iid template {input:?}: field {name_str:?} must be exactly {ID_FIELD_BITS} bits");
			}
			let mut value = 0;
			if let Some(value_str) = value_str {
				if name != IidFieldName::Deployment {
					bail!(
						"iid template {input:?}: field {name_str:?} cannot take a value (only deployment is operator-assigned)"
					);
				}
				let parsed: u64 = value_str.parse().map_err(|_| {
					anyhow!("iid template {input:?}: field {name_str:?} bad value {value_str:?}")
				})?;
				if parsed > mask_for_bits(bits) {
					bail!("iid template {input:?}: deployment value {parsed} does not fit {bits} bits");
				}
				value = parsed;
			}
			total_bits = total_bits
				.checked_add(bits)
				.ok_or_else(|| anyhow!("iid template {input:?}: fields total too many bits"))?;
			fields.push(IidField { name, bits, value });
		}
		if total_bits != IID_BITS {
			bail!("iid template {input:?}: fields total {total_bits} bits, want exactly {IID_BITS}");
		}
		Ok(Self { fields })
	}

	/// Decode the low 64 bits of a source address. Returns `None` when a
	/// `deployment` field's decoded value does not match its configured value.
	fn decode(&self, iid: u64) -> Option<DecodedIid> {
		let mut decoded = DecodedIid::default();
		let mut remaining = IID_BITS;
		for field in &self.fields {
			remaining -= field.bits;
			let value = if field.bits == 0 {
				0
			} else {
				(iid >> remaining) & mask_for_bits(field.bits)
			};
			match field.name {
				IidFieldName::Agent => decoded.agent = Some(value as u32),
				IidFieldName::Sandfs => decoded.sandfs = Some(value as u32),
				IidFieldName::Epoch => decoded.epoch = Some(value),
				IidFieldName::Rand => {},
				IidFieldName::Deployment => {
					if value != field.value {
						return None;
					}
					decoded.deployment = Some(value);
				},
			}
		}
		Some(decoded)
	}
}

fn mask_for_bits(bits: u32) -> u64 {
	if bits == 64 {
		u64::MAX
	} else {
		(1u64 << bits) - 1
	}
}

/// Test helper: build a full IPv6 source address for a prefix/subnet/IID.
#[cfg(test)]
fn address(prefix_subnet: &str, iid_groups: &str) -> IpAddr {
	format!("{prefix_subnet}:{iid_groups}").parse().unwrap()
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::config::{RawSandswapConfig, RawSandswapDeployment};

	fn single(prefix: &str, template: &str) -> SandswapConfig {
		SandswapConfig::parse(Some(RawSandswapConfig {
			deployments: vec![RawSandswapDeployment {
				name: Some("test".to_string()),
				prefix: prefix.to_string(),
				iid_template: template.to_string(),
			}],
			egress: None,
		}))
		.expect("sandswap config should parse")
	}

	#[test]
	fn parses_all_supported_layouts() {
		for template in [
			"agent:32,sandfs:32",
			"agent:32,epoch:32",
			"sandfs:32,epoch:32",
			"sandfs:32,rand:32",
			"agent:32,rand:32",
			"agent:32,epoch:16,rand:16",
			"deployment:16=42,agent:32,epoch:16",
			"deployment:16,agent:32,epoch:16",
			"agent:32,sandfs:32,epoch:0",
			"epoch:64",
			"rand:64",
		] {
			IidTemplate::parse(template)
				.unwrap_or_else(|e| panic!("template {template:?} should parse: {e}"));
		}
	}

	#[test]
	fn rejects_invalid_templates() {
		for template in [
			"",
			"   ",
			"agent:32",
			"agent:16,epoch:48",
			"sandfs:31,epoch:33",
			"agent:32,sandfs:31",
			"agent:32,foo:32",
			"agent:32,epoch:16",
			"agent:32,sandfs:32,epoch:16",
			"agent:32=1,epoch:32",
			"deployment:16=70000,agent:32,epoch:16",
			"agent:-1,epoch:65",
			"agent:32,,",
		] {
			assert!(
				IidTemplate::parse(template).is_err(),
				"template {template:?} should be rejected"
			);
		}
	}

	#[test]
	fn decodes_msb_first_layouts() {
		let cfg = single("fd00:5341:4e01::/48", "agent:32,sandfs:32");
		let addr: IpAddr = "fd00:5341:4e01:1:1b2c:3d4e:abcd:ef01".parse().unwrap();
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.agent_id.as_deref(), Some("agent-1b2c3d4e"));
		assert_eq!(identity.sandfs_id.as_deref(), Some("sandfs-abcdef01"));
		assert_eq!(identity.epoch, None);
		assert_eq!(identity.deployment, None);
	}

	#[test]
	fn decodes_epoch_and_optional_fields() {
		let cfg = single("fd00:5341:4e01::/48", "agent:32,epoch:32");
		let addr = address("fd00:5341:4e01:2", "0abc:1234:0:2a");
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.agent_id.as_deref(), Some("agent-0abc1234"));
		assert_eq!(identity.sandfs_id, None);
		assert_eq!(identity.epoch, Some(0x2a));

		let cfg = single("fd00:5341:4e01::/48", "sandfs:32,rand:32");
		let addr = address("fd00:5341:4e01:3", "0abc:1234:dead:beef");
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.sandfs_id.as_deref(), Some("sandfs-0abc1234"));
		assert_eq!(identity.agent_id, None);
		assert_eq!(identity.epoch, None);

		let cfg = single("fd00:5341:4e01::/48", "agent:32,epoch:16,rand:16");
		let addr = address("fd00:5341:4e01:4", "1b2c:3d4e:1234:beef");
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.agent_id.as_deref(), Some("agent-1b2c3d4e"));
		assert_eq!(identity.epoch, Some(0x1234));
	}

	#[test]
	fn deployment_field_is_validated_against_template() {
		let cfg = single("fd00:5341:4e01::/48", "deployment:16=42,agent:32,epoch:16");
		let addr = address("fd00:5341:4e01:5", "2a:1b2c:3d4e:1234");
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.deployment, Some(42));
		assert_eq!(identity.agent_id.as_deref(), Some("agent-1b2c3d4e"));
		assert_eq!(identity.epoch, Some(0x1234));

		let addr = address("fd00:5341:4e01:5", "2b:1b2c:3d4e:1234");
		assert!(cfg.identify(addr).is_none());
	}

	#[test]
	fn shared_prefix_deployments_are_disambiguated_by_deployment_field() {
		let cfg = SandswapConfig::parse(Some(RawSandswapConfig {
			deployments: vec![
				RawSandswapDeployment {
					name: Some("prod-a".to_string()),
					prefix: "fd00:5341:4e01::/48".to_string(),
					iid_template: "deployment:16=1,agent:32,epoch:16".to_string(),
				},
				RawSandswapDeployment {
					name: Some("prod-b".to_string()),
					prefix: "fd00:5341:4e01::/48".to_string(),
					iid_template: "deployment:16=2,agent:32,epoch:16".to_string(),
				},
			],
			egress: None,
		}))
		.expect("config should parse");

		let addr = address("fd00:5341:4e01:6", "2:1b2c:3d4e:1");
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.deployment, Some(2));
		assert_eq!(identity.agent_id.as_deref(), Some("agent-1b2c3d4e"));
		assert_eq!(identity.epoch, Some(1));

		let addr = address("fd00:5341:4e01:6", "1:1b2c:3d4e:2");
		let identity = cfg.identify(addr).expect("identity");
		assert_eq!(identity.deployment, Some(1));
		assert_eq!(identity.epoch, Some(2));
	}

	#[test]
	fn boot_iid_and_unknown_prefixes_are_unidentified() {
		let cfg = single("fd00:5341:4e01::/48", "agent:32,sandfs:32");
		let boot: IpAddr = "fd00:5341:4e01:1::".parse().unwrap();
		assert!(cfg.identify(boot).is_none());
		let other: IpAddr = "fd00:5341:4e02:1:1b2c:3d4e:abcd:ef01".parse().unwrap();
		assert!(cfg.identify(other).is_none());
		let v4: IpAddr = "10.0.0.1".parse().unwrap();
		assert!(cfg.identify(v4).is_none());
	}

	#[test]
	fn config_rejects_bad_prefix_and_template() {
		let bad_prefix = RawSandswapConfig {
			deployments: vec![RawSandswapDeployment {
				name: None,
				prefix: "not-a-cidr".to_string(),
				iid_template: "agent:32,sandfs:32".to_string(),
			}],
			egress: None,
		};
		let err = SandswapConfig::parse(Some(bad_prefix)).unwrap_err();
		assert!(err.to_string().contains("prefix"), "{err}");

		let prefix_too_long = RawSandswapConfig {
			deployments: vec![RawSandswapDeployment {
				name: None,
				prefix: "fd00::/65".to_string(),
				iid_template: "agent:32,sandfs:32".to_string(),
			}],
			egress: None,
		};
		let err = SandswapConfig::parse(Some(prefix_too_long)).unwrap_err();
		assert!(err.to_string().contains("/64"), "{err}");

		let bad_template = RawSandswapConfig {
			deployments: vec![RawSandswapDeployment {
				name: None,
				prefix: "fd00:5341:4e01::/48".to_string(),
				iid_template: "agent:16,sandfs:32".to_string(),
			}],
			egress: None,
		};
		let err = SandswapConfig::parse(Some(bad_template)).unwrap_err();
		assert!(err.to_string().contains("iidTemplate"), "{err}");
	}

	#[test]
	fn cel_exposes_decoded_identity() {
		use cel::types::dynamic::DynamicType;
		let cfg = single("fd00:5341:4e01::/48", "agent:32,sandfs:32");
		let identity = cfg
			.identify(address("fd00:5341:4e01:1", "1b2c:3d4e:abcd:ef01"))
			.expect("identity");
		use cel::Value;
		let val = identity.materialize();
		assert_eq!(val.json().unwrap()["agentId"], "agent-1b2c3d4e");
		assert_eq!(val.json().unwrap()["sandfsId"], "sandfs-abcdef01");
		let _ = Value::Null;
	}
}
