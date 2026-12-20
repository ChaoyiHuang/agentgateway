//! Sandswap egress integration for agentgateway.
//!
//! This crate is kept independent from the agentgateway core so the
//! Sandswap-specific behavior (IPv6 IID identity, transparent interception,
//! SNI passthrough and dynamic policy enforcement) can be upgraded together
//! with Sandswap while agentgateway core hooks stay minimal.

pub mod config;
mod egress;
mod http_proxy;
pub mod identity;
mod mitm;
pub mod net;
pub mod observability;
pub mod policy;
pub mod ratelimit;
pub mod sni;
mod tcp;
mod udp;

pub use config::{
	CredentialConfig, EgressConfig, MitmConfig, RawSandswapConfig, RawSandswapCredential,
	RawSandswapDeployment, RawSandswapEgress, RawSandswapMitm, RawSandswapPolicy,
	default_blocked_cidrs, is_blocked,
};
pub use egress::Runtime;
pub use identity::{SandswapConfig, SandswapDeployment, SandswapIdentity};
pub use observability::Metrics;
pub use policy::{
	BodyMatch, CompiledBodyMatch, CompiledPolicy, Decision, DialTarget, FlowInfo, HttpFlow,
	HttpMatch, Inspection, PolicyAction, PolicyClient, PolicyDocument, PolicyRequest, PolicyRule,
	Protocol, RateLimit, RuleEffects,
};
pub use ratelimit::{RateKind, RateLimiter};
pub use sni::{SniResult, parse_sni};

/// Emit an egress audit event. Info-level when `auditLog` is enabled, debug otherwise.
#[macro_export]
macro_rules! sandswap_audit {
	($ctx:expr, $($arg:tt)*) => {{
		if $ctx.cfg.audit_log {
			tracing::info!(target: "sandswap::audit", $($arg)*);
		} else {
			tracing::debug!(target: "sandswap::audit", $($arg)*);
		}
	}};
}
