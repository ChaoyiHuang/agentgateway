//! Sandswap egress integration for agentgateway.
//!
//! This crate is kept independent from the agentgateway core so the
//! Sandswap-specific behavior (IPv6 IID identity, transparent interception,
//! SNI passthrough and dynamic policy enforcement) can be upgraded together
//! with Sandswap while agentgateway core hooks stay minimal.

pub mod config;
mod egress;
pub mod identity;
pub mod net;
pub mod policy;
pub mod sni;
mod tcp;
mod udp;

pub use config::{
	EgressConfig, RawSandswapConfig, RawSandswapDeployment, RawSandswapEgress, RawSandswapPolicy,
	default_blocked_cidrs, is_blocked,
};
pub use egress::Runtime;
pub use identity::{SandswapConfig, SandswapDeployment, SandswapIdentity};
pub use policy::{
	CompiledPolicy, Decision, DialTarget, FlowInfo, PolicyAction, PolicyClient, PolicyDocument,
	PolicyRequest, PolicyRule, Protocol,
};
pub use sni::{SniResult, parse_sni};
