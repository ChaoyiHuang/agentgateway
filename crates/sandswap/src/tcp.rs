//! Transparent IPv6 TCP egress with SNI passthrough policy enforcement.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agent_core::drain::DrainWatcher;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::egress::{EgressContext, dial_hostname};
use crate::net::PrefixStream;
use crate::observability::Metrics;
use crate::policy::{Decision, DialTarget, FlowInfo, Protocol};
use crate::ratelimit::RateKind;
use crate::sni::{SniResult, parse_sni};

pub(crate) async fn run(
	listener: std::net::TcpListener,
	ctx: EgressContext,
	drain: DrainWatcher,
) -> anyhow::Result<()> {
	let listener = tokio::net::TcpListener::from_std(listener)?;
	let limit = Arc::new(Semaphore::new(ctx.cfg.max_connections));
	let mut tasks: JoinSet<()> = JoinSet::new();
	let wait = drain.wait_for_drain();
	tokio::pin!(wait);
	loop {
		tokio::select! {
			_ = &mut wait => break,
			res = listener.accept() => {
				let (stream, peer) = match res {
					Ok(v) => v,
					Err(e) => {
						warn!("sandswap TCP accept error: {e}");
						tokio::time::sleep(Duration::from_millis(10)).await;
						continue;
					},
				};
				Metrics::inc(&ctx.metrics.tcp_connections_total);
				let Ok(permit) = limit.clone().try_acquire_owned() else {
					Metrics::inc(&ctx.metrics.tcp_denied_total);
					debug!(%peer, "sandswap TCP connection limit reached; rejecting");
					continue;
				};
				let ctx = ctx.clone();
				tasks.spawn(async move {
					let _permit = permit;
					handle_connection(stream, peer, ctx).await;
				});
				reap_finished(&mut tasks);
			},
		}
	}
	let deadline = tokio::time::Instant::now() + ctx.cfg.drain_timeout;
	while !tasks.is_empty() {
		let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
		if remaining.is_zero() {
			break;
		}
		tokio::select! {
			_ = tasks.join_next() => {},
			_ = tokio::time::sleep(remaining) => break,
		}
	}
	tasks.abort_all();
	Ok(())
}

fn reap_finished(tasks: &mut JoinSet<()>) {
	while let Some(res) = tasks.try_join_next() {
		if let Err(e) = res
			&& !e.is_cancelled()
		{
			warn!("sandswap TCP connection task failed: {e}");
		}
	}
}

async fn handle_connection(mut stream: TcpStream, peer: SocketAddr, ctx: EgressContext) {
	let Some(identity) = ctx.identify(peer.ip()) else {
		Metrics::inc(&ctx.metrics.tcp_denied_total);
		debug!(%peer, "sandswap egress denied: unidentified source address");
		return;
	};
	let dst = match stream.local_addr() {
		Ok(dst) => dst,
		Err(e) => {
			Metrics::inc(&ctx.metrics.tcp_denied_total);
			debug!(%peer, "sandswap egress failed to read original destination: {e}");
			return;
		},
	};
	if dst.port() == 0 || dst.ip().is_unspecified() {
		Metrics::inc(&ctx.metrics.tcp_denied_total);
		debug!(%peer, %dst, "sandswap egress denied: original destination unavailable (is TPROXY configured?)");
		return;
	}
	if ctx.is_blocked(dst.ip()) || !ctx.dns_allowed(dst) {
		Metrics::inc(&ctx.metrics.tcp_denied_total);
		crate::sandswap_audit!(
			ctx,
			protocol = "tcp",
			identity_agent = ?identity.agent_id,
			identity_sandfs = ?identity.sandfs_id,
			peer = %peer,
			dst = %dst,
			decision = "deny",
			reason = "blocked destination",
			"sandswap egress decision"
		);
		debug!(%peer, %dst, "sandswap egress denied: blocked destination");
		return;
	}

	let (sni, prefix) = sniff_sni(&mut stream, ctx.cfg.sni_sniff_timeout).await;
	let flow = FlowInfo {
		protocol: Protocol::Tcp,
		destination: dst,
		sni: sni.as_deref(),
		http: None,
	};
	let policy = match ctx.policy_for(&identity).await {
		Ok(policy) => policy,
		Err(reason) => {
			Metrics::inc(&ctx.metrics.tcp_denied_total);
			crate::sandswap_audit!(
				ctx,
				protocol = "tcp",
				identity_agent = ?identity.agent_id,
				identity_sandfs = ?identity.sandfs_id,
				peer = %peer,
				dst = %dst,
				sni = ?sni,
				decision = "deny",
				reason = %reason,
				"sandswap egress decision"
			);
			debug!(%peer, %dst, "sandswap egress denied: {reason}");
			return;
		},
	};
	let (rule, target) = match policy.evaluate_connection(&flow) {
		Decision::Allow { rule, target } => {
			if !ctx.check_rate(&identity, &policy, RateKind::Tcp) {
				Metrics::inc(&ctx.metrics.tcp_denied_total);
				crate::sandswap_audit!(
					ctx,
					protocol = "tcp",
					identity_agent = ?identity.agent_id,
					identity_sandfs = ?identity.sandfs_id,
					peer = %peer,
					dst = %dst,
					decision = "deny",
					reason = "rate limited",
					"sandswap egress decision"
				);
				debug!(%peer, %dst, "sandswap egress denied: rate limited");
				return;
			}
			Metrics::inc(&ctx.metrics.tcp_allowed_total);
			crate::sandswap_audit!(
				ctx,
				protocol = "tcp",
				identity_agent = ?identity.agent_id,
				identity_sandfs = ?identity.sandfs_id,
				peer = %peer,
				dst = %dst,
				sni = ?sni,
				rule = %rule,
				decision = "allow",
				"sandswap egress decision"
			);
			(rule, target)
		},
		Decision::Deny { rule, reason } => {
			Metrics::inc(&ctx.metrics.tcp_denied_total);
			crate::sandswap_audit!(
				ctx,
				protocol = "tcp",
				identity_agent = ?identity.agent_id,
				identity_sandfs = ?identity.sandfs_id,
				peer = %peer,
				dst = %dst,
				sni = ?sni,
				rule = ?rule,
				decision = "deny",
				reason = %reason,
				"sandswap egress decision"
			);
			debug!(%peer, %dst, sni = ?sni, "sandswap egress denied: {reason} (rule {rule:?})");
			return;
		},
	};
	match target {
		DialTarget::TlsIntercept { host, .. } => {
			let Some(mitm) = ctx.mitm.clone() else {
				Metrics::inc(&ctx.metrics.tcp_denied_total);
				debug!(%peer, %dst, sni = ?sni, "sandswap egress denied: TLS interception requested but MITM is not configured");
				return;
			};
			if let Err(e) =
				crate::http_proxy::serve_tls(stream, prefix, ctx, identity, policy, dst, host, mitm).await
			{
				debug!(%peer, %dst, sni = ?sni, "sandswap HTTPS inspection ended: {e}");
			}
			return;
		},
		DialTarget::HttpOriginal(dial_dst) => {
			if let Err(e) =
				crate::http_proxy::serve_plain(stream, prefix, ctx, identity, policy, dial_dst).await
			{
				debug!(%peer, %dst, "sandswap HTTP inspection ended: {e}");
			}
			return;
		},
		DialTarget::Original(target) => {
			if ctx.is_blocked(target.ip()) {
				debug!(%peer, %dst, "sandswap egress denied: blocked dial destination");
				return;
			}
			let upstream = dial_original(target, ctx.cfg.connect_timeout).await;
			match upstream {
				Ok(mut upstream) => {
					debug!(%peer, %dst, sni = ?sni, rule = %rule, "sandswap TCP passthrough allowed");
					let mut downstream = PrefixStream::new(stream, prefix);
					if let Err(e) = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await {
						debug!(%peer, %dst, "sandswap TCP proxy ended: {e}");
					}
				},
				Err(e) => {
					Metrics::inc(&ctx.metrics.tcp_upstream_errors_total);
					debug!(%peer, %dst, sni = ?sni, rule = %rule, "sandswap egress upstream connect failed: {e}");
				},
			}
		},
		DialTarget::Sni { host, port } => {
			let upstream =
				dial_hostname(&host, port, ctx.cfg.connect_timeout, &ctx.cfg.blocked_cidrs).await;
			match upstream {
				Ok(mut upstream) => {
					debug!(%peer, %dst, sni = ?sni, rule = %rule, "sandswap TCP passthrough allowed");
					let mut downstream = PrefixStream::new(stream, prefix);
					if let Err(e) = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await {
						debug!(%peer, %dst, "sandswap TCP proxy ended: {e}");
					}
				},
				Err(e) => {
					Metrics::inc(&ctx.metrics.tcp_upstream_errors_total);
					debug!(%peer, %dst, sni = ?sni, rule = %rule, "sandswap egress upstream connect failed: {e}");
				},
			}
		},
	}
}

async fn dial_original(dst: SocketAddr, timeout: Duration) -> anyhow::Result<TcpStream> {
	tokio::time::timeout(timeout, TcpStream::connect(dst))
		.await
		.map_err(|_| anyhow::anyhow!("connect timeout"))?
		.map_err(Into::into)
}

/// Consume an initial stream prefix looking for a TLS ClientHello SNI.
/// Returns the SNI (when found) and every consumed byte so the caller can
/// replay them to the upstream via `PrefixStream`.
async fn sniff_sni(stream: &mut TcpStream, timeout: Duration) -> (Option<String>, Vec<u8>) {
	let deadline = tokio::time::Instant::now() + timeout;
	let mut prefix = Vec::with_capacity(512);
	let mut chunk = [0u8; 4096];
	loop {
		match parse_sni(&prefix) {
			SniResult::Found(sni) => return (Some(sni), prefix),
			SniResult::NoSni | SniResult::NotTls | SniResult::Malformed => {
				return (None, prefix);
			},
			SniResult::NeedMore => {},
		}
		let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
		if remaining.is_zero() {
			return (None, prefix);
		}
		match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
			Ok(Ok(0)) => return (None, prefix),
			Ok(Ok(n)) => {
				prefix.extend_from_slice(&chunk[..n]);
				if prefix.len() > 32 * 1024 {
					return (None, prefix);
				}
			},
			Ok(Err(_)) | Err(_) => return (None, prefix),
		}
	}
}
