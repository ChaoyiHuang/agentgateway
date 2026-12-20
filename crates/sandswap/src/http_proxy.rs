//! Intercepted HTTP/HTTPS proxying with per-request policy and header effects.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, anyhow};
use bytes::Bytes;
use http::header::{
	CONNECTION, HOST, HeaderMap, HeaderName, HeaderValue, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::debug;

use crate::egress::{EgressContext, dial_hostname};
use crate::identity::SandswapIdentity;
use crate::mitm::Mitm;
use crate::net::PrefixStream;
use crate::observability::Metrics;
use crate::policy::{CompiledPolicy, Decision, DialTarget, FlowInfo, HttpFlow, Protocol};

type ProxyBody = BoxBody<Bytes, io::Error>;

#[derive(Clone)]
enum Upstream {
	Tls { host: String, port: u16 },
	Plain { addr: SocketAddr },
}

#[derive(Clone)]
struct HttpProxy {
	ctx: EgressContext,
	identity: SandswapIdentity,
	policy: Arc<CompiledPolicy>,
	dst: SocketAddr,
	sni: Option<String>,
	upstream: Upstream,
	mitm: Option<Arc<Mitm>>,
}

/// Terminate TLS with a dynamically issued certificate for `sni` and proxy
/// the decrypted HTTP/1.1 requests upstream over TLS.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_tls(
	downstream: TcpStream,
	prefix: Vec<u8>,
	ctx: EgressContext,
	identity: SandswapIdentity,
	policy: Arc<CompiledPolicy>,
	dst: SocketAddr,
	sni: String,
	mitm: Arc<Mitm>,
) -> anyhow::Result<()> {
	let server_config = mitm.server_config(&sni)?;
	let acceptor = TlsAcceptor::from(server_config);
	let stream = PrefixStream::new(downstream, prefix);
	let tls = match acceptor.accept(stream).await {
		Ok(tls) => {
			Metrics::inc(&ctx.metrics.mitm_handshakes_total);
			tls
		},
		Err(e) => {
			Metrics::inc(&ctx.metrics.mitm_handshake_failures_total);
			return Err(e).context("MITM TLS handshake");
		},
	};
	let state = HttpProxy {
		ctx,
		identity,
		policy,
		dst,
		sni: Some(sni.clone()),
		upstream: Upstream::Tls {
			host: sni,
			port: dst.port(),
		},
		mitm: Some(mitm),
	};
	serve_connection(tls, state).await
}

/// Proxy plaintext HTTP/1.1 requests and dial the original destination.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_plain(
	downstream: TcpStream,
	prefix: Vec<u8>,
	ctx: EgressContext,
	identity: SandswapIdentity,
	policy: Arc<CompiledPolicy>,
	dst: SocketAddr,
) -> anyhow::Result<()> {
	let stream = PrefixStream::new(downstream, prefix);
	let state = HttpProxy {
		ctx,
		identity,
		policy,
		dst,
		sni: None,
		upstream: Upstream::Plain { addr: dst },
		mitm: None,
	};
	serve_connection(stream, state).await
}

async fn serve_connection<S>(stream: S, state: HttpProxy) -> anyhow::Result<()>
where
	S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
	let service = service_fn(move |req| {
		let state = state.clone();
		async move { Ok::<_, Infallible>(state.handle(req).await) }
	});
	server_http1::Builder::new()
		.serve_connection(TokioIo::new(stream), service)
		.await
		.context("HTTP inspection connection")?;
	Ok(())
}

impl HttpProxy {
	fn deny(&self, status: StatusCode, message: &'static str) -> Response<ProxyBody> {
		Metrics::inc(&self.ctx.metrics.http_denied_total);
		text_response(status, message)
	}

	async fn handle(&self, req: Request<Incoming>) -> Response<ProxyBody> {
		Metrics::inc(&self.ctx.metrics.http_requests_total);
		let (parts, body) = req.into_parts();
		// Upgrade/WebSocket tunnels are not supported through HTTP inspection.
		if parts.headers.contains_key(UPGRADE)
			|| parts
				.headers
				.get_all(CONNECTION)
				.iter()
				.filter_map(|value| value.to_str().ok())
				.any(|value| {
					value
						.split(',')
						.any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
				}) {
			return text_response(
				StatusCode::FORBIDDEN,
				"sandswap egress: upgrades are not supported",
			);
		}
		let (authority, authority_with_port) = request_authority(&parts);
		let Some(authority) = authority else {
			return text_response(StatusCode::BAD_REQUEST, "sandswap egress: missing Host");
		};
		let flow = FlowInfo {
			protocol: Protocol::Tcp,
			destination: self.dst,
			sni: self.sni.as_deref(),
			http: Some(HttpFlow {
				method: parts.method.as_str(),
				path: parts.uri.path(),
				authority: Some(authority.as_str()),
			}),
		};
		let decision = self.policy.evaluate(&flow);
		let Decision::Allow { rule, target } = decision else {
			crate::sandswap_audit!(
				self.ctx,
				protocol = "http",
				identity_agent = ?self.identity.agent_id,
				identity_sandfs = ?self.identity.sandfs_id,
				peer_dst = %self.dst,
				sni = ?self.sni,
				method = %parts.method,
				path = %parts.uri.path(),
				authority = %authority,
				decision = "deny",
				"sandswap egress decision"
			);
			return self.deny(StatusCode::FORBIDDEN, "sandswap egress denied");
		};
		crate::sandswap_audit!(
			self.ctx,
			protocol = "http",
			identity_agent = ?self.identity.agent_id,
			identity_sandfs = ?self.identity.sandfs_id,
			peer_dst = %self.dst,
			sni = ?self.sni,
			method = %parts.method,
			path = %parts.uri.path(),
			authority = %authority,
			rule = %rule,
			decision = "allow",
			"sandswap egress decision"
		);
		let target_matches = match (&self.upstream, &target) {
			(
				Upstream::Tls { host, port },
				DialTarget::TlsIntercept {
					host: target_host,
					port: target_port,
				},
			) => host == target_host && port == target_port,
			(Upstream::Plain { addr }, DialTarget::HttpOriginal(target_addr)) => addr == target_addr,
			_ => false,
		};
		if !target_matches {
			return self.deny(
				StatusCode::FORBIDDEN,
				"sandswap egress denied: rule mode mismatch",
			);
		}
		let Some(effects) = self.policy.rule_effects(&rule) else {
			return self.deny(
				StatusCode::FORBIDDEN,
				"sandswap egress denied: unknown rule",
			);
		};

		let mut headers = parts.headers.clone();
		sanitize_hop_by_hop(&mut headers);
		for (name, value) in &effects.set_headers {
			headers.insert(name.clone(), value.clone());
		}
		for credential in &effects.credentials {
			let Some(credential) = self.ctx.credentials.get(credential) else {
				debug!(
					?credential,
					"sandswap egress denied: credential is not configured"
				);
				Metrics::inc(&self.ctx.metrics.credential_missing_total);
				return self.deny(
					StatusCode::FORBIDDEN,
					"sandswap egress: credential unavailable",
				);
			};
			headers.insert(credential.header.clone(), credential.value.clone());
		}
		if !headers.contains_key(HOST)
			&& let Some(authority) = authority_with_port
			&& let Ok(value) = HeaderValue::from_str(&authority)
		{
			headers.insert(HOST, value);
		}
		let path_and_query = parts
			.uri
			.path_and_query()
			.map(|value| value.as_str())
			.unwrap_or("/");
		let uri = match path_and_query.parse::<Uri>() {
			Ok(uri) => uri,
			Err(_) => {
				return text_response(StatusCode::BAD_REQUEST, "sandswap egress: invalid URI");
			},
		};
		let mut upstream_req = Request::new(body);
		*upstream_req.method_mut() = parts.method;
		*upstream_req.version_mut() = Version::HTTP_11;
		*upstream_req.uri_mut() = uri;
		*upstream_req.headers_mut() = headers;

		let result = match &self.upstream {
			Upstream::Tls { host, port } => self.forward_tls(upstream_req, host, *port).await,
			Upstream::Plain { addr } => self.forward_plain(upstream_req, *addr).await,
		};
		match result {
			Ok(response) => response,
			Err(e) => {
				debug!("sandswap egress upstream HTTP error: {e:#}");
				text_response(StatusCode::BAD_GATEWAY, "sandswap egress upstream error")
			},
		}
	}

	async fn forward_tls(
		&self,
		req: Request<Incoming>,
		host: &str,
		port: u16,
	) -> anyhow::Result<Response<ProxyBody>> {
		let tcp = dial_hostname(
			host,
			port,
			self.ctx.cfg.connect_timeout,
			&self.ctx.cfg.blocked_cidrs,
		)
		.await?;
		let mitm = self.mitm.as_ref().context("MITM is not configured")?;
		let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
			.map_err(|e| anyhow!("invalid upstream SNI host {host}: {e}"))?;
		let tls = tokio::time::timeout(
			self.ctx.cfg.connect_timeout,
			tokio_rustls::TlsConnector::from(mitm.client_config()).connect(server_name, tcp),
		)
		.await
		.map_err(|_| anyhow!("upstream TLS handshake timeout"))?
		.context("upstream TLS handshake")?;
		self.forward_over(tls, req).await
	}

	async fn forward_plain(
		&self,
		req: Request<Incoming>,
		addr: SocketAddr,
	) -> anyhow::Result<Response<ProxyBody>> {
		let tcp = tokio::time::timeout(self.ctx.cfg.connect_timeout, TcpStream::connect(addr))
			.await
			.map_err(|_| anyhow!("upstream connect timeout"))?
			.context("upstream connect")?;
		self.forward_over(tcp, req).await
	}

	async fn forward_over<S>(
		&self,
		stream: S,
		req: Request<Incoming>,
	) -> anyhow::Result<Response<ProxyBody>>
	where
		S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
	{
		let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream))
			.await
			.context("upstream HTTP handshake")?;
		tokio::spawn(async move {
			if let Err(e) = conn.await {
				debug!("sandswap upstream HTTP connection ended: {e}");
			}
		});
		let response = sender
			.send_request(req)
			.await
			.context("upstream HTTP request")?;
		Ok(response_to_proxy(response))
	}
}

fn response_to_proxy(response: Response<Incoming>) -> Response<ProxyBody> {
	let (parts, body) = response.into_parts();
	let mut headers = parts.headers;
	sanitize_hop_by_hop(&mut headers);
	let mut out = Response::new(body.map_err(io::Error::other).boxed());
	*out.status_mut() = parts.status;
	*out.version_mut() = Version::HTTP_11;
	*out.headers_mut() = headers;
	out
}

fn text_response(status: StatusCode, message: &'static str) -> Response<ProxyBody> {
	let body = Full::new(Bytes::from_static(message.as_bytes()))
		.map_err(|never| -> io::Error { match never {} })
		.boxed();
	Response::builder()
		.status(status)
		.header(http::header::CONTENT_TYPE, "text/plain")
		.body(body)
		.expect("static response is valid")
}

fn sanitize_hop_by_hop(headers: &mut HeaderMap) {
	let connection_tokens: Vec<String> = headers
		.get_all(CONNECTION)
		.iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(|value| value.split(','))
		.map(|token| token.trim().to_ascii_lowercase())
		.filter(|token| !token.is_empty())
		.collect();
	for token in connection_tokens {
		if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
			headers.remove(name);
		}
	}
	for name in [
		CONNECTION,
		TE,
		TRAILER,
		TRANSFER_ENCODING,
		UPGRADE,
		HeaderName::from_static("keep-alive"),
		HeaderName::from_static("proxy-connection"),
		HeaderName::from_static("proxy-authenticate"),
		HeaderName::from_static("proxy-authorization"),
	] {
		headers.remove(name);
	}
}

fn normalize_host(raw: &str) -> String {
	let raw = raw.trim();
	let raw = raw
		.strip_prefix('[')
		.and_then(|rest| rest.split_once(']').map(|(h, _)| h))
		.unwrap_or(raw);
	raw.trim_end_matches('.').to_ascii_lowercase()
}

fn host_from_header(raw: &str) -> Option<String> {
	let raw = raw.trim();
	if raw.is_empty() {
		return None;
	}
	if let Some(rest) = raw.strip_prefix('[') {
		let end = rest.find(']')?;
		let host = normalize_host(&rest[..end]);
		return (!host.is_empty()).then_some(host);
	}
	let host = raw.split(':').next().unwrap_or(raw);
	let host = normalize_host(host);
	(!host.is_empty()).then_some(host)
}

fn request_authority(parts: &http::request::Parts) -> (Option<String>, Option<String>) {
	if let Some(authority) = parts.uri.authority() {
		let host = normalize_host(authority.host());
		let value = authority.as_str().to_string();
		return ((!host.is_empty()).then_some(host), Some(value));
	}
	if let Some(host) = parts
		.headers
		.get(HOST)
		.and_then(|value| value.to_str().ok())
	{
		let host_trimmed = host.trim().to_string();
		let normalized = host_from_header(&host_trimmed);
		return (normalized, Some(host_trimmed));
	}
	(None, None)
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::collections::HashMap;
	use std::time::Duration;

	use http::header::AUTHORIZATION;
	use tokio::io::{AsyncReadExt, AsyncWriteExt};

	use crate::config::{CredentialConfig, EgressConfig};
	use crate::identity::SandswapConfig;
	use crate::policy::{PolicyClient, PolicyDocument};

	fn test_context(credentials: Vec<(&str, &str, &str)>) -> EgressContext {
		let cfg = EgressConfig {
			tcp_port: 0,
			udp_port: 0,
			policy_url: "http://127.0.0.1:1".to_string(),
			policy_token: None,
			policy_timeout: Duration::from_secs(1),
			policy_cache_ttl: Duration::from_secs(30),
			policy_negative_cache_ttl: Duration::from_secs(5),
			blocked_cidrs: Vec::new(),
			sni_sniff_timeout: Duration::from_secs(1),
			connect_timeout: Duration::from_secs(2),
			max_connections: 10,
			udp_session_idle_timeout: Duration::from_secs(5),
			metrics_port: None,
			audit_log: false,
			mitm: None,
			credentials: HashMap::new(),
		};
		let policy = PolicyClient::new(&cfg).expect("policy client");
		let mut creds = HashMap::new();
		for (name, header, value) in credentials {
			creds.insert(
				name.to_string(),
				CredentialConfig {
					header: HeaderName::from_bytes(header.as_bytes()).unwrap(),
					value: HeaderValue::from_str(value).unwrap(),
				},
			);
		}
		EgressContext {
			cfg: Arc::new(cfg),
			identities: Arc::new(SandswapConfig::default()),
			policy,
			mitm: None,
			credentials: Arc::new(creds),
			metrics: Arc::new(Metrics::default()),
		}
	}

	#[tokio::test]
	async fn plaintext_http_inspection_applies_policy_and_credentials() {
		let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let upstream_addr = upstream.local_addr().unwrap();
		let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
		tokio::spawn(async move {
			let (mut socket, _) = upstream.accept().await.unwrap();
			let mut buf = vec![0u8; 8192];
			let n = socket.read(&mut buf).await.unwrap();
			let request = String::from_utf8_lossy(&buf[..n]).to_string();
			let _ = seen_tx.send(request);
			let _ = socket
				.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				.await;
		});

		let doc: PolicyDocument = serde_json::from_value(serde_json::json!({
			"policyId": "http-test",
			"rules": [{
				"id": "plain-http",
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [upstream_addr.port()],
				"destinationCidrs": ["127.0.0.1/32"],
				"inspection": "http",
				"http": {"authorities": ["example.com"], "pathPrefixes": ["/public/"]},
				"setHeaders": {"X-Sandswap": "1"},
				"credentials": ["test-cred"]
			}]
		}))
		.unwrap();
		let policy =
			Arc::new(CompiledPolicy::compile(doc, Duration::from_secs(30)).expect("compile policy"));
		let ctx = test_context(vec![("test-cred", "authorization", "Bearer secret")]);
		let identity = SandswapIdentity {
			deployment: None,
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: None,
			epoch: None,
		};

		let downstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let downstream_addr = downstream.local_addr().unwrap();
		let serve_policy = policy.clone();
		let serve_ctx = ctx.clone();
		let serve_identity = identity.clone();
		tokio::spawn(async move {
			let (stream, _) = downstream.accept().await.unwrap();
			let _ = serve_plain(
				stream,
				Vec::new(),
				serve_ctx,
				serve_identity,
				serve_policy,
				upstream_addr,
			)
			.await;
		});

		let mut client = tokio::net::TcpStream::connect(downstream_addr)
			.await
			.unwrap();
		client
			.write_all(b"GET /public/hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
			.await
			.unwrap();
		let mut response = Vec::new();
		tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
			.await
			.expect("response timeout")
			.unwrap();
		let response = String::from_utf8_lossy(&response);
		assert!(response.starts_with("HTTP/1.1 200"), "{response}");
		assert!(response.ends_with("ok"), "{response}");

		let request = tokio::time::timeout(Duration::from_secs(5), seen_rx)
			.await
			.unwrap()
			.unwrap();
		assert!(
			request.starts_with("GET /public/hello HTTP/1.1"),
			"{request}"
		);
		assert!(
			request.to_ascii_lowercase().contains("x-sandswap: 1"),
			"{request}"
		);
		assert!(
			request
				.to_ascii_lowercase()
				.contains("authorization: bearer secret"),
			"{request}"
		);
		let _ = AUTHORIZATION;
	}

	#[tokio::test]
	async fn http_inspection_denies_unmatched_authority() {
		let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let upstream_addr = upstream.local_addr().unwrap();
		let contacted = Arc::new(std::sync::atomic::AtomicBool::new(false));
		let contacted_server = contacted.clone();
		tokio::spawn(async move {
			if upstream.accept().await.is_ok() {
				contacted_server.store(true, std::sync::atomic::Ordering::SeqCst);
			}
		});
		let doc: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"id": "plain-http",
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [upstream_addr.port()],
				"destinationCidrs": ["127.0.0.1/32"],
				"inspection": "http",
				"http": {"authorities": ["example.com"]}
			}]
		}))
		.unwrap();
		let policy =
			Arc::new(CompiledPolicy::compile(doc, Duration::from_secs(30)).expect("compile policy"));
		let ctx = test_context(Vec::new());
		let identity = SandswapIdentity {
			deployment: None,
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: None,
			epoch: None,
		};
		let downstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let downstream_addr = downstream.local_addr().unwrap();
		tokio::spawn(async move {
			let (stream, _) = downstream.accept().await.unwrap();
			let _ = serve_plain(stream, Vec::new(), ctx, identity, policy, upstream_addr).await;
		});
		let mut client = tokio::net::TcpStream::connect(downstream_addr)
			.await
			.unwrap();
		client
			.write_all(b"GET / HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n")
			.await
			.unwrap();
		let mut response = Vec::new();
		tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
			.await
			.expect("response timeout")
			.unwrap();
		let response = String::from_utf8_lossy(&response);
		assert!(response.starts_with("HTTP/1.1 403"), "{response}");
		assert!(!contacted.load(std::sync::atomic::Ordering::SeqCst));
	}

	#[tokio::test]
	async fn mitm_tls_intercept_forwards_http_with_effects() {
		use rcgen::{
			BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
			KeyUsagePurpose,
		};
		use rustls::pki_types::pem::PemObject;
		use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let dir = std::env::temp_dir();
		let nonce = format!(
			"sandswap-mitm-e2e-{}",
			std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.unwrap()
				.as_nanos()
		);
		let make_ca = || {
			let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
			params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
			params.key_usages.push(KeyUsagePurpose::KeyCertSign);
			params.key_usages.push(KeyUsagePurpose::DigitalSignature);
			let key = KeyPair::generate().unwrap();
			let cert = params.self_signed(&key).unwrap();
			(cert.pem(), key)
		};
		let (ca1_pem, ca1_key) = make_ca();
		let (ca2_pem, ca2_key) = make_ca();
		let ca1_cert_path = dir.join(format!("{nonce}-ca1.pem"));
		let ca1_key_path = dir.join(format!("{nonce}-ca1.key"));
		let ca2_cert_path = dir.join(format!("{nonce}-ca2.pem"));
		std::fs::write(&ca1_cert_path, &ca1_pem).unwrap();
		std::fs::write(&ca1_key_path, ca1_key.serialize_pem()).unwrap();
		std::fs::write(&ca2_cert_path, &ca2_pem).unwrap();

		let issuer2 = rcgen::Issuer::from_ca_cert_pem(&ca2_pem, ca2_key).unwrap();
		let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
		server_params
			.distinguished_name
			.push(DnType::CommonName, "localhost");
		server_params
			.key_usages
			.push(KeyUsagePurpose::DigitalSignature);
		server_params
			.extended_key_usages
			.push(ExtendedKeyUsagePurpose::ServerAuth);
		let server_key = KeyPair::generate().unwrap();
		let server_cert = server_params.signed_by(&server_key, &issuer2).unwrap();
		let mut server_tls = rustls::ServerConfig::builder()
			.with_no_client_auth()
			.with_single_cert(
				vec![server_cert.der().clone()],
				PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
			)
			.unwrap();
		server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];

		let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let upstream_addr = upstream_listener.local_addr().unwrap();
		let upstream_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
		let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
		tokio::spawn(async move {
			let (tcp, _) = upstream_listener.accept().await.unwrap();
			let mut tls = upstream_acceptor.accept(tcp).await.unwrap();
			let mut buf = vec![0u8; 8192];
			let n = tls.read(&mut buf).await.unwrap();
			let _ = seen_tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
			let _ = tls
				.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				.await;
		});

		let mitm = Arc::new(
			crate::mitm::Mitm::new(&crate::config::MitmConfig {
				ca_cert_file: ca1_cert_path.clone(),
				ca_key_file: ca1_key_path.clone(),
				leaf_ttl: Duration::from_secs(60),
				cache_capacity: 8,
				upstream_ca_cert_file: Some(ca2_cert_path.clone()),
			})
			.unwrap(),
		);
		let mut ctx = test_context(vec![("test-cred", "authorization", "Bearer secret")]);
		ctx.mitm = Some(mitm.clone());
		let doc: PolicyDocument = serde_json::from_value(serde_json::json!({
			"rules": [{
				"id": "mitm",
				"action": "allow",
				"protocols": ["tcp"],
				"ports": [upstream_addr.port()],
				"sni": ["localhost"],
				"inspection": "tlsIntercept",
				"http": {
					"methods": ["GET"],
					"pathPrefixes": ["/v1/"],
					"authorities": ["localhost"]
				},
				"setHeaders": {"X-Sandswap": "1"},
				"credentials": ["test-cred"]
			}]
		}))
		.unwrap();
		let policy =
			Arc::new(CompiledPolicy::compile(doc, Duration::from_secs(30)).expect("compile policy"));
		let identity = SandswapIdentity {
			deployment: None,
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: None,
			epoch: None,
		};
		let dst = SocketAddr::from(([127, 0, 0, 1], upstream_addr.port()));
		let downstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let downstream_addr = downstream.local_addr().unwrap();
		let serve_ctx = ctx.clone();
		let serve_identity = identity.clone();
		let serve_policy = policy.clone();
		let serve_mitm = mitm.clone();
		tokio::spawn(async move {
			let (stream, _) = downstream.accept().await.unwrap();
			let _ = serve_tls(
				stream,
				Vec::new(),
				serve_ctx,
				serve_identity,
				serve_policy,
				dst,
				"localhost".to_string(),
				serve_mitm,
			)
			.await;
		});

		let mut roots = rustls::RootCertStore::empty();
		for cert in CertificateDer::pem_slice_iter(ca1_pem.as_bytes()) {
			roots.add(cert.unwrap()).unwrap();
		}
		let mut client_tls = rustls::ClientConfig::builder()
			.with_root_certificates(roots)
			.with_no_client_auth();
		client_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
		let tcp = tokio::net::TcpStream::connect(downstream_addr)
			.await
			.unwrap();
		let mut client = tokio_rustls::TlsConnector::from(Arc::new(client_tls))
			.connect(
				rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap(),
				tcp,
			)
			.await
			.expect("MITM client handshake should trust the MITM CA");
		client
			.write_all(b"GET /v1/test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
			.await
			.unwrap();
		let mut response = Vec::new();
		tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
			.await
			.expect("response timeout")
			.unwrap();
		let response = String::from_utf8_lossy(&response);
		assert!(response.starts_with("HTTP/1.1 200"), "{response}");
		assert!(response.ends_with("ok"), "{response}");
		let request = tokio::time::timeout(Duration::from_secs(5), seen_rx)
			.await
			.unwrap()
			.unwrap();
		assert!(request.starts_with("GET /v1/test HTTP/1.1"), "{request}");
		assert!(
			request.to_ascii_lowercase().contains("x-sandswap: 1"),
			"{request}"
		);
		assert!(
			request
				.to_ascii_lowercase()
				.contains("authorization: bearer secret"),
			"{request}"
		);
		let _ = std::fs::remove_file(&ca1_cert_path);
		let _ = std::fs::remove_file(&ca1_key_path);
		let _ = std::fs::remove_file(&ca2_cert_path);
	}
}
