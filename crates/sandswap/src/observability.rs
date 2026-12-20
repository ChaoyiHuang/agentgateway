//! Lightweight metrics and optional Prometheus text endpoint for the Sandswap egress data plane.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agent_core::drain::DrainWatcher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tracing::debug;

#[derive(Debug, Default)]
pub struct Metrics {
	pub tcp_connections_total: AtomicU64,
	pub tcp_allowed_total: AtomicU64,
	pub tcp_denied_total: AtomicU64,
	pub tcp_upstream_errors_total: AtomicU64,
	pub udp_datagrams_total: AtomicU64,
	pub udp_sessions_total: AtomicU64,
	pub udp_denied_total: AtomicU64,
	pub policy_lookups_total: AtomicU64,
	pub policy_unknown_total: AtomicU64,
	pub policy_failures_total: AtomicU64,
	pub mitm_handshakes_total: AtomicU64,
	pub mitm_handshake_failures_total: AtomicU64,
	pub http_requests_total: AtomicU64,
	pub http_denied_total: AtomicU64,
	pub credential_missing_total: AtomicU64,
}

impl Metrics {
	pub fn inc(counter: &AtomicU64) {
		counter.fetch_add(1, Ordering::Relaxed);
	}

	pub fn render_prometheus(&self) -> String {
		let mut out = String::new();
		let mut emit = |name: &str, help: &str, counter: &AtomicU64| {
			out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n"));
			out.push_str(&format!("{name} {}\n", counter.load(Ordering::Relaxed)));
		};
		emit(
			"sandswap_egress_tcp_connections_total",
			"Transparent TCP connections accepted.",
			&self.tcp_connections_total,
		);
		emit(
			"sandswap_egress_tcp_allowed_total",
			"Transparent TCP connections allowed by policy.",
			&self.tcp_allowed_total,
		);
		emit(
			"sandswap_egress_tcp_denied_total",
			"Transparent TCP connections denied.",
			&self.tcp_denied_total,
		);
		emit(
			"sandswap_egress_tcp_upstream_errors_total",
			"TCP upstream connection failures.",
			&self.tcp_upstream_errors_total,
		);
		emit(
			"sandswap_egress_udp_datagrams_total",
			"UDP datagrams received on the transparent listener.",
			&self.udp_datagrams_total,
		);
		emit(
			"sandswap_egress_udp_sessions_total",
			"UDP sessions allowed by policy.",
			&self.udp_sessions_total,
		);
		emit(
			"sandswap_egress_udp_denied_total",
			"UDP datagrams/sessions denied.",
			&self.udp_denied_total,
		);
		emit(
			"sandswap_egress_policy_lookups_total",
			"Policy lookups performed.",
			&self.policy_lookups_total,
		);
		emit(
			"sandswap_egress_policy_unknown_total",
			"Policy lookups with no policy for the identity.",
			&self.policy_unknown_total,
		);
		emit(
			"sandswap_egress_policy_failures_total",
			"Policy service lookup failures (fail-closed).",
			&self.policy_failures_total,
		);
		emit(
			"sandswap_egress_mitm_handshakes_total",
			"Successful TLS interception handshakes.",
			&self.mitm_handshakes_total,
		);
		emit(
			"sandswap_egress_mitm_handshake_failures_total",
			"Failed TLS interception handshakes.",
			&self.mitm_handshake_failures_total,
		);
		emit(
			"sandswap_egress_http_requests_total",
			"Intercepted HTTP requests evaluated.",
			&self.http_requests_total,
		);
		emit(
			"sandswap_egress_http_denied_total",
			"Intercepted HTTP requests denied.",
			&self.http_denied_total,
		);
		emit(
			"sandswap_egress_credential_missing_total",
			"Requests denied because a configured credential was unavailable.",
			&self.credential_missing_total,
		);
		out
	}
}

/// Minimal HTTP/1.1 metrics endpoint serving `/metrics`.
pub async fn run_metrics_server(
	listener: std::net::TcpListener,
	metrics: Arc<Metrics>,
	drain: DrainWatcher,
) -> anyhow::Result<()> {
	let listener = TcpListener::from_std(listener)?;
	let mut tasks: JoinSet<()> = JoinSet::new();
	let wait = drain.wait_for_drain();
	tokio::pin!(wait);
	loop {
		tokio::select! {
			_ = &mut wait => break,
			res = listener.accept() => {
				let (mut stream, _) = match res {
					Ok(v) => v,
					Err(e) => {
						debug!("sandswap metrics accept error: {e}");
						continue;
					},
				};
				let metrics = metrics.clone();
				tasks.spawn(async move {
					let mut buf = [0u8; 1024];
					let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
					let request = String::from_utf8_lossy(&buf);
					let path = request
						.lines()
						.next()
						.and_then(|line| line.split_whitespace().nth(1))
						.unwrap_or("");
					let response = if path == "/metrics" {
						let body = metrics.render_prometheus();
						format!(
							"HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
							body.len(),
							body
						)
					} else {
						"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
					};
					let _ = stream.write_all(response.as_bytes()).await;
					let _ = stream.shutdown().await;
				});
				while tasks.try_join_next().is_some() {}
			},
		}
	}
	tasks.abort_all();
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn renders_prometheus_counters() {
		let metrics = Metrics::default();
		Metrics::inc(&metrics.tcp_connections_total);
		Metrics::inc(&metrics.tcp_allowed_total);
		let rendered = metrics.render_prometheus();
		assert!(rendered.contains("sandswap_egress_tcp_connections_total 1"));
		assert!(rendered.contains("# TYPE sandswap_egress_tcp_connections_total counter"));
		assert!(rendered.contains("sandswap_egress_tcp_allowed_total 1"));
		assert!(rendered.contains("sandswap_egress_http_denied_total 0"));
	}
}
