//! Sandswap egress runtime: transparent IPv6 TCP/UDP interception, identity
//! resolution, dynamic policy enforcement and SNI passthrough.

use std::collections::HashMap;
use std::sync::Arc;

use agent_core::drain::DrainWatcher;
use anyhow::Context;
use ipnet::IpNet;
use tokio::task::JoinSet;

use crate::config::{CredentialConfig, EgressConfig};
use crate::identity::{SandswapConfig, SandswapIdentity};
use crate::mitm::Mitm;
use crate::net;
use crate::observability::{Metrics, run_metrics_server};
use crate::policy::{CompiledPolicy, PolicyClient};
use crate::ratelimit::{RateKind, RateLimiter};
use crate::{tcp, udp};

/// Shared state used by the TCP and UDP data planes.
#[derive(Clone)]
pub struct EgressContext {
	pub(crate) cfg: Arc<EgressConfig>,
	pub(crate) identities: Arc<SandswapConfig>,
	pub(crate) policy: PolicyClient,
	pub(crate) mitm: Option<Arc<Mitm>>,
	pub(crate) credentials: Arc<HashMap<String, CredentialConfig>>,
	pub(crate) metrics: Arc<Metrics>,
	pub(crate) rate_limiter: Arc<RateLimiter>,
}

impl EgressContext {
	pub(crate) fn is_blocked(&self, ip: std::net::IpAddr) -> bool {
		crate::config::is_blocked(&self.cfg.blocked_cidrs, ip)
	}

	pub(crate) fn check_rate(
		&self,
		identity: &SandswapIdentity,
		policy: &CompiledPolicy,
		kind: RateKind,
	) -> bool {
		let Some(limit) = policy.rate_limit() else {
			return true;
		};
		let rate = match kind {
			RateKind::Tcp => limit.tcp_connections_per_second,
			RateKind::Udp => limit.udp_sessions_per_second,
			RateKind::Http => limit.http_requests_per_second,
		};
		let Some(rate) = rate else {
			return true;
		};
		self.rate_limiter.allow(
			&identity.rate_key(),
			kind,
			Some(rate),
			limit.burst_for(rate),
		)
	}

	pub(crate) fn dns_allowed(&self, dst: std::net::SocketAddr) -> bool {
		dst.port() != 53 || self.cfg.dns_servers.is_empty() || self.cfg.dns_servers.contains(&dst.ip())
	}

	pub(crate) fn identify(&self, peer: std::net::IpAddr) -> Option<SandswapIdentity> {
		self.identities.identify(peer)
	}

	pub(crate) async fn policy_for(
		&self,
		identity: &SandswapIdentity,
	) -> Result<Arc<CompiledPolicy>, String> {
		Metrics::inc(&self.metrics.policy_lookups_total);
		match self.policy.policy_for(identity).await {
			Ok(Some(policy)) => Ok(policy),
			Ok(None) => {
				Metrics::inc(&self.metrics.policy_unknown_total);
				Err("no policy for identity".to_string())
			},
			Err(e) => {
				Metrics::inc(&self.metrics.policy_failures_total);
				Err(format!("policy lookup failed: {e}"))
			},
		}
	}
}

/// Bound Sandswap egress runtime. Sockets are bound synchronously in `bind`
/// so configuration/bind failures fail gateway startup (fail-closed).
pub struct Runtime {
	ctx: EgressContext,
	tcp_listener: Option<std::net::TcpListener>,
	udp_listener: Option<std::net::UdpSocket>,
	metrics_listener: Option<std::net::TcpListener>,
}

impl Runtime {
	/// Bind transparent IPv6 sockets for the configured egress runtime.
	/// Returns `Ok(None)` when `config.sandswap.egress` is absent or disabled.
	pub fn bind(cfg: SandswapConfig) -> anyhow::Result<Option<Self>> {
		let SandswapConfig {
			deployments,
			egress,
		} = cfg;
		let Some(egress) = egress else {
			return Ok(None);
		};
		let tcp_listener = if egress.tcp_port != 0 {
			Some(
				net::create_transparent_tcp_listener(egress.tcp_port)
					.with_context_anyhow("bind sandswap TCP transparent listener")?,
			)
		} else {
			None
		};
		let udp_listener = if egress.udp_port != 0 {
			Some(
				net::create_transparent_udp_listener(egress.udp_port)
					.with_context_anyhow("bind sandswap UDP transparent listener")?,
			)
		} else {
			None
		};
		let metrics_listener = if let Some(port) = egress.metrics_port {
			let addr =
				std::net::SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port);
			let listener =
				std::net::TcpListener::bind(addr).with_context_anyhow("bind sandswap metrics listener")?;
			listener
				.set_nonblocking(true)
				.context("set metrics listener nonblocking")?;
			Some(listener)
		} else {
			None
		};
		let metrics = Arc::new(Metrics::default());
		let rate_limiter = Arc::new(RateLimiter::default());
		let policy = PolicyClient::new(&egress)?;
		let mitm = egress
			.mitm
			.as_ref()
			.map(Mitm::new)
			.transpose()?
			.map(Arc::new);
		let credentials = Arc::new(egress.credentials.clone());
		let identities = Arc::new(SandswapConfig {
			deployments,
			egress: None,
		});
		let cfg = Arc::new(egress);
		Ok(Some(Self {
			ctx: EgressContext {
				cfg,
				identities,
				policy,
				mitm,
				credentials,
				metrics: metrics.clone(),
				rate_limiter,
			},
			tcp_listener,
			udp_listener,
			metrics_listener,
		}))
	}

	/// Run until the drain signal is received or a listener fails.
	pub async fn run(self, drain: DrainWatcher) -> anyhow::Result<()> {
		let mut tasks = JoinSet::new();
		if let Some(listener) = self.metrics_listener {
			let metrics = self.ctx.metrics.clone();
			let drain = drain.clone();
			tasks.spawn(async move { run_metrics_server(listener, metrics, drain).await });
		}
		if let Some(listener) = self.tcp_listener {
			let ctx = self.ctx.clone();
			let drain = drain.clone();
			tasks.spawn(async move { tcp::run(listener, ctx, drain).await });
		}
		if let Some(listener) = self.udp_listener {
			let ctx = self.ctx.clone();
			let drain = drain.clone();
			tasks.spawn(async move { udp::run(listener, ctx, drain).await });
		}
		let mut result: anyhow::Result<()> = Ok(());
		while let Some(joined) = tasks.join_next().await {
			match joined {
				Ok(Ok(())) => {},
				Ok(Err(e)) => {
					tracing::error!("sandswap egress listener failed: {e:#}");
					result = Err(e);
					tasks.abort_all();
					break;
				},
				Err(e) if e.is_cancelled() => {},
				Err(e) => {
					tracing::error!("sandswap egress task join error: {e}");
					result = Err(anyhow::anyhow!("sandswap egress task join error: {e}"));
				},
			}
		}
		result
	}
}

/// Minimal extension trait so we can add context without importing anyhow in every module.
trait ContextAnyhow<T> {
	fn with_context_anyhow(self, msg: &'static str) -> anyhow::Result<T>;
}

impl<T, E: std::fmt::Display + std::fmt::Debug + Send + Sync + 'static> ContextAnyhow<T>
	for Result<T, E>
{
	fn with_context_anyhow(self, msg: &'static str) -> anyhow::Result<T> {
		self.map_err(|e| anyhow::anyhow!("{msg}: {e}"))
	}
}

/// Helper used by TCP/UDP modules for resolving dial targets.
pub(crate) async fn dial_hostname(
	host: &str,
	port: u16,
	timeout: std::time::Duration,
	blocked: &[IpNet],
) -> anyhow::Result<tokio::net::TcpStream> {
	let deadline = tokio::time::Instant::now() + timeout;
	let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
		.await
		.map_err(|_| anyhow::anyhow!("DNS lookup timeout for {host}"))?
		.map_err(|e| anyhow::anyhow!("DNS lookup failed for {host}: {e}"))?;
	let mut last_err: Option<anyhow::Error> = None;
	for addr in lookup {
		if crate::config::is_blocked(blocked, addr.ip()) {
			tracing::debug!(%addr, %host, "sandswap egress denied resolved blocked address");
			continue;
		}
		let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
		if remaining.is_zero() {
			last_err = Some(anyhow::anyhow!("connect timeout for {host}"));
			break;
		}
		match tokio::time::timeout(remaining, tokio::net::TcpStream::connect(addr)).await {
			Ok(Ok(stream)) => return Ok(stream),
			Ok(Err(e)) => last_err = Some(e.into()),
			Err(_) => {
				last_err = Some(anyhow::anyhow!("connect timeout for {host}"));
				break;
			},
		}
	}
	Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no address resolved for {host}")))
}
