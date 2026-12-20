//! Transparent IPv6 UDP egress (QUIC, DNS and other UDP protocols).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::time::Duration;

use agent_core::drain::DrainWatcher;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::debug;

use crate::egress::EgressContext;
use crate::net;
use crate::observability::Metrics;
use crate::policy::Decision;
use crate::policy::{DialTarget, FlowInfo, Protocol};
use crate::ratelimit::RateKind;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
	client: SocketAddr,
	original_dst: SocketAddr,
}

#[allow(deprecated)]
pub(crate) async fn run(
	listener: std::net::UdpSocket,
	ctx: EgressContext,
	drain: DrainWatcher,
) -> anyhow::Result<()> {
	let listener = tokio::io::unix::AsyncFd::new(listener)?;
	let mut buf = vec![0u8; 65535];
	let mut sessions: HashMap<FlowKey, mpsc::Sender<Vec<u8>>> = HashMap::new();
	let mut tasks: JoinSet<()> = JoinSet::new();
	let wait = drain.wait_for_drain();
	tokio::pin!(wait);
	loop {
		tokio::select! {
			_ = &mut wait => break,
			ready = listener.readable() => {
				let mut guard = match ready {
					Ok(g) => g,
					Err(e) => return Err(e.into()),
				};
				let received = guard.try_io(|inner| {
					net::recv_udp_with_orig_dst(inner.get_ref().as_raw_fd(), &mut buf)
				});
				let dg = match received {
					Ok(Ok(dg)) => dg,
					Ok(Err(e)) => {
						debug!("sandswap UDP receive error: {e}");
						continue;
					},
					Err(_) => continue,
				};
				Metrics::inc(&ctx.metrics.udp_datagrams_total);
				let Some(dst) = dg.dst else {
					Metrics::inc(&ctx.metrics.udp_denied_total);
					debug!(src = %dg.src, "sandswap UDP dropped datagram without original destination");
					continue;
				};
				let Some(identity) = ctx.identify(dg.src.ip()) else {
					Metrics::inc(&ctx.metrics.udp_denied_total);
					debug!(src = %dg.src, "sandswap UDP denied: unidentified source address");
					continue;
				};
				if ctx.is_blocked(dst.ip()) || !ctx.dns_allowed(dst) {
					Metrics::inc(&ctx.metrics.udp_denied_total);
					crate::sandswap_audit!(
						ctx,
						protocol = "udp",
						identity_agent = ?identity.agent_id,
						identity_sandfs = ?identity.sandfs_id,
						src = %dg.src,
						dst = %dst,
						decision = "deny",
						reason = "blocked destination",
						"sandswap egress decision"
					);
					debug!(src = %dg.src, %dst, "sandswap UDP denied: blocked destination");
					continue;
				}
				let key = FlowKey { client: dg.src, original_dst: dst };
				if let Some(tx) = sessions.get(&key)
					&& !tx.is_closed()
				{
					if tx.try_send(buf[..dg.len].to_vec()).is_err() {
						debug!(src = %dg.src, %dst, "sandswap UDP session queue full; dropping datagram");
					}
					continue;
				}
				let flow = FlowInfo {
					protocol: Protocol::Udp,
					destination: dst,
					sni: None,
					http: None,
				};
				let policy = match ctx.policy_for(&identity).await {
					Ok(policy) => policy,
					Err(reason) => {
						Metrics::inc(&ctx.metrics.udp_denied_total);
						crate::sandswap_audit!(
							ctx,
							protocol = "udp",
							identity_agent = ?identity.agent_id,
							identity_sandfs = ?identity.sandfs_id,
							src = %dg.src,
							dst = %dst,
							decision = "deny",
							reason = %reason,
							"sandswap egress decision"
						);
						debug!(src = %dg.src, %dst, "sandswap UDP denied: {reason}");
						continue;
					},
				};
				let (target, rule) = match policy.evaluate_connection(&flow) {
					Decision::Allow { rule, target } => (target, rule),
					Decision::Deny { rule, reason } => {
						Metrics::inc(&ctx.metrics.udp_denied_total);
						crate::sandswap_audit!(
							ctx,
							protocol = "udp",
							identity_agent = ?identity.agent_id,
							identity_sandfs = ?identity.sandfs_id,
							src = %dg.src,
							dst = %dst,
							rule = ?rule,
							decision = "deny",
							reason = %reason,
							"sandswap egress decision"
						);
						debug!(src = %dg.src, %dst, "sandswap UDP denied: {reason}");
						continue;
					},
				};
				let target = match target {
					DialTarget::Original(target) => target,
					_ => {
						Metrics::inc(&ctx.metrics.udp_denied_total);
						debug!(src = %dg.src, %dst, "sandswap UDP denied: inspection dial target is not valid for UDP");
						continue;
					},
				};
				if ctx.is_blocked(target.ip()) {
					Metrics::inc(&ctx.metrics.udp_denied_total);
					debug!(src = %dg.src, %target, "sandswap UDP denied: blocked dial destination");
					continue;
				}
				let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
				let outbound = match tokio::net::UdpSocket::bind(bind_addr).await {
					Ok(s) => s,
					Err(e) => {
						Metrics::inc(&ctx.metrics.udp_denied_total);
						debug!(src = %dg.src, %target, "sandswap UDP outbound bind failed: {e}");
						continue;
					},
				};
				if let Err(e) = outbound.connect(target).await {
					Metrics::inc(&ctx.metrics.udp_denied_total);
					debug!(src = %dg.src, %target, "sandswap UDP outbound connect failed: {e}");
					continue;
				}
				let reply = match net::create_transparent_udp_reply_socket(dst)
					.and_then(|s| tokio::net::UdpSocket::from_std(s).map_err(Into::into))
				{
					Ok(s) => s,
					Err(e) => {
						Metrics::inc(&ctx.metrics.udp_denied_total);
						debug!(src = %dg.src, %dst, "sandswap UDP reply socket failed: {e}");
						continue;
					},
				};
				let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
				let idle = ctx.cfg.udp_session_idle_timeout;
				let client = dg.src;
				tasks.spawn(async move {
					run_session(outbound, reply, rx, client, idle).await;
				});
				if tx.try_send(buf[..dg.len].to_vec()).is_err() {
					debug!(src = %dg.src, %dst, "sandswap UDP session queue full; dropping datagram");
				}
				if !ctx.check_rate(&identity, &policy, RateKind::Udp) {
					Metrics::inc(&ctx.metrics.udp_denied_total);
					crate::sandswap_audit!(
						ctx,
						protocol = "udp",
						identity_agent = ?identity.agent_id,
						identity_sandfs = ?identity.sandfs_id,
						src = %dg.src,
						dst = %dst,
						decision = "deny",
						reason = "rate limited",
						"sandswap egress decision"
					);
					debug!(src = %dg.src, %dst, "sandswap UDP denied: rate limited");
					continue;
				}
				Metrics::inc(&ctx.metrics.udp_sessions_total);
				crate::sandswap_audit!(
					ctx,
					protocol = "udp",
					identity_agent = ?identity.agent_id,
					identity_sandfs = ?identity.sandfs_id,
					src = %dg.src,
					dst = %dst,
					target = %target,
					rule = %rule,
					decision = "allow",
					"sandswap egress decision"
				);
				debug!(src = %dg.src, %dst, %target, rule = %rule, "sandswap UDP session allowed");
				sessions.insert(key, tx);
				if sessions.len() > 4096 {
					sessions.retain(|_, tx| !tx.is_closed());
				}
			},
		}
	}
	drop(sessions);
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

async fn run_session(
	outbound: tokio::net::UdpSocket,
	reply: tokio::net::UdpSocket,
	mut rx: mpsc::Receiver<Vec<u8>>,
	client: SocketAddr,
	idle: Duration,
) {
	let mut buf = vec![0u8; 65535];
	let mut deadline = tokio::time::Instant::now() + idle;
	loop {
		tokio::select! {
			maybe = rx.recv() => {
				let Some(packet) = maybe else { break; };
				if let Err(e) = outbound.send(&packet).await {
					debug!("sandswap UDP upstream send error: {e}");
				}
				deadline = tokio::time::Instant::now() + idle;
			},
			res = outbound.recv(&mut buf) => {
				match res {
					Ok(n) if n > 0 => {
						if let Err(e) = reply.send_to(&buf[..n], client).await {
							debug!("sandswap UDP reply send error: {e}");
						}
						deadline = tokio::time::Instant::now() + idle;
					},
					Ok(_) => {},
					Err(e) => {
						debug!("sandswap UDP upstream receive error: {e}");
						break;
					},
				}
			},
			_ = tokio::time::sleep_until(deadline) => break,
		}
	}
}
