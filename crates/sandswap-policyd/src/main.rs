//! Standalone dynamic policy service for Sandswap egress gateways.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use anyhow::{Context, bail};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sandswap::{PolicyDocument, PolicyRequest};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyFile {
	/// Policy returned when no selector matches.
	#[serde(default)]
	default: Option<PolicyDocument>,
	/// First matching selector wins.
	#[serde(default)]
	selectors: Vec<Selector>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Selector {
	#[serde(default)]
	deployment: Option<u64>,
	/// Exact id, or `*` to match any present value.
	#[serde(default)]
	agent_id: Option<String>,
	/// Exact id, or `*` to match any present value.
	#[serde(default)]
	sandfs_id: Option<String>,
	#[serde(default)]
	epoch: Option<u64>,
	policy: PolicyDocument,
}

fn matches_u64(selector: Option<u64>, actual: Option<u64>) -> bool {
	match selector {
		None => true,
		Some(expected) => actual == Some(expected),
	}
}

fn matches_str(selector: Option<&str>, actual: Option<&str>) -> bool {
	match selector {
		None => true,
		Some("*") => actual.is_some(),
		Some(expected) => actual == Some(expected),
	}
}

impl Selector {
	fn matches(&self, request: &PolicyRequest) -> bool {
		matches_u64(self.deployment, request.deployment)
			&& matches_str(self.agent_id.as_deref(), request.agent_id.as_deref())
			&& matches_str(self.sandfs_id.as_deref(), request.sandfs_id.as_deref())
			&& matches_u64(self.epoch, request.epoch)
	}
}

#[derive(Debug, Clone)]
struct Loaded {
	mtime: Option<SystemTime>,
	file: PolicyFile,
}

fn load(path: &Path) -> anyhow::Result<Loaded> {
	let metadata =
		std::fs::metadata(path).with_context(|| format!("stat policy config {}", path.display()))?;
	let text = std::fs::read_to_string(path)
		.with_context(|| format!("read policy config {}", path.display()))?;
	let file: PolicyFile = serde_norway::from_str(&text)
		.with_context(|| format!("parse policy config {}", path.display()))?;
	Ok(Loaded {
		mtime: metadata.modified().ok(),
		file,
	})
}

struct AppState {
	path: PathBuf,
	loaded: RwLock<Loaded>,
	token: Option<String>,
}

impl AppState {
	fn snapshot(&self) -> anyhow::Result<PolicyFile> {
		let mtime = std::fs::metadata(&self.path)
			.and_then(|metadata| metadata.modified())
			.ok();
		{
			let guard = self.loaded.read().unwrap();
			if mtime.is_some() && guard.mtime == mtime {
				return Ok(guard.file.clone());
			}
		}
		match load(&self.path) {
			Ok(new) => {
				let file = new.file.clone();
				*self.loaded.write().unwrap() = new;
				Ok(file)
			},
			Err(e) => {
				// Keep serving the last good policy on reload failure.
				eprintln!("policy reload failed: {e:#}");
				Ok(self.loaded.read().unwrap().file.clone())
			},
		}
	}
}

async fn policy_handler(
	State(state): State<Arc<AppState>>,
	headers: HeaderMap,
	Json(request): Json<PolicyRequest>,
) -> Response {
	if let Some(expected) = &state.token {
		let provided = headers
			.get(header::AUTHORIZATION)
			.and_then(|value| value.to_str().ok())
			.and_then(|value| value.strip_prefix("Bearer "));
		if provided != Some(expected.as_str()) {
			return (
				StatusCode::UNAUTHORIZED,
				Json(serde_json::json!({"error": "unauthorized"})),
			)
				.into_response();
		}
	}
	let file = match state.snapshot() {
		Ok(file) => file,
		Err(e) => {
			return (
				StatusCode::SERVICE_UNAVAILABLE,
				Json(serde_json::json!({"error": e.to_string()})),
			)
				.into_response();
		},
	};
	if let Some(selector) = file.selectors.iter().find(|s| s.matches(&request)) {
		return Json(selector.policy.clone()).into_response();
	}
	if let Some(default) = file.default {
		return Json(default).into_response();
	}
	(
		StatusCode::NOT_FOUND,
		Json(serde_json::json!({"error": "no policy for identity"})),
	)
		.into_response()
}

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
	let pem = std::fs::read_to_string(path)
		.with_context(|| format!("read certificate {}", path.display()))?;
	let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
		.collect::<Result<Vec<_>, _>>()
		.with_context(|| format!("parse certificates {}", path.display()))?;
	if certs.is_empty() {
		bail!(
			"certificate file {} contains no certificates",
			path.display()
		);
	}
	Ok(certs)
}

fn build_tls_config(
	cert_path: &Path,
	key_path: &Path,
	client_ca_path: Option<&Path>,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
	let certs = load_certs(cert_path)?;
	let key_pem = std::fs::read_to_string(key_path)
		.with_context(|| format!("read private key {}", key_path.display()))?;
	let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
		.with_context(|| format!("parse private key {}", key_path.display()))?;
	let builder = rustls::ServerConfig::builder();
	let builder = if let Some(ca_path) = client_ca_path {
		let mut roots = RootCertStore::empty();
		for cert in load_certs(ca_path)? {
			roots.add(cert).context("add client CA certificate")?;
		}
		let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
			.build()
			.context("build mTLS client verifier")?;
		builder.with_client_cert_verifier(verifier)
	} else {
		builder.with_no_client_auth()
	};
	let mut config = builder
		.with_single_cert(certs, key)
		.context("build TLS server config")?;
	config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
	Ok(axum_server::tls_rustls::RustlsConfig::from_config(
		Arc::new(config),
	))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
	let mut listen = "127.0.0.1:18080".to_string();
	let mut config_path: Option<PathBuf> = None;
	let mut token: Option<String> = std::env::var("SANDSWAP_POLICY_TOKEN").ok();
	let mut tls_cert: Option<PathBuf> = None;
	let mut tls_key: Option<PathBuf> = None;
	let mut client_ca: Option<PathBuf> = None;
	let mut args = std::env::args().skip(1);
	while let Some(arg) = args.next() {
		match arg.as_str() {
			"--listen" => {
				listen = args
					.next()
					.ok_or_else(|| anyhow::anyhow!("--listen requires a value"))?;
			},
			"--config" => {
				config_path = Some(PathBuf::from(
					args
						.next()
						.ok_or_else(|| anyhow::anyhow!("--config requires a value"))?,
				));
			},
			"--token" => {
				token = Some(
					args
						.next()
						.ok_or_else(|| anyhow::anyhow!("--token requires a value"))?,
				);
			},
			"--tls-cert" => {
				tls_cert =
					Some(PathBuf::from(args.next().ok_or_else(|| {
						anyhow::anyhow!("--tls-cert requires a value")
					})?));
			},
			"--tls-key" => {
				tls_key =
					Some(PathBuf::from(args.next().ok_or_else(|| {
						anyhow::anyhow!("--tls-key requires a value")
					})?));
			},
			"--client-ca" => {
				client_ca =
					Some(PathBuf::from(args.next().ok_or_else(|| {
						anyhow::anyhow!("--client-ca requires a value")
					})?));
			},
			"-h" | "--help" => {
				println!(
					"usage: sandswap-policyd --config <policies.yaml> [--listen 127.0.0.1:18080] [--token <bearer>]"
				);
				return Ok(());
			},
			other => bail!("unknown argument {other:?}"),
		}
	}
	let path = config_path.ok_or_else(|| anyhow::anyhow!("--config is required"))?;
	let loaded = load(&path)?;
	let state = Arc::new(AppState {
		path,
		loaded: RwLock::new(loaded),
		token: token.filter(|t| !t.is_empty()),
	});
	let app = Router::new()
		.route("/v1/policy", post(policy_handler))
		.route("/healthz", get(|| async { "ok" }))
		.with_state(state);
	match (tls_cert, tls_key) {
		(None, None) => {
			if client_ca.is_some() {
				bail!("--client-ca requires --tls-cert and --tls-key");
			}
			let listener = tokio::net::TcpListener::bind(&listen)
				.await
				.with_context(|| format!("bind {listen}"))?;
			eprintln!("sandswap-policyd listening on {listen}");
			axum::serve(listener, app).await?;
		},
		(Some(cert), Some(key)) => {
			let tls = build_tls_config(&cert, &key, client_ca.as_deref())?;
			let addr: SocketAddr = listen
				.parse()
				.with_context(|| format!("invalid listen address {listen:?}"))?;
			eprintln!("sandswap-policyd listening on {listen} (TLS)");
			axum_server::bind_rustls(addr, tls)
				.serve(app.into_make_service())
				.await
				.with_context(|| format!("serve {listen}"))?;
		},
		_ => bail!("--tls-cert and --tls-key must be set together"),
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn selector_matching() {
		let selector = Selector {
			deployment: Some(42),
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: Some("*".to_string()),
			epoch: None,
			policy: PolicyDocument::default(),
		};
		let request = PolicyRequest {
			deployment: Some(42),
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: Some("sandfs-abcdef01".to_string()),
			epoch: Some(1),
		};
		assert!(selector.matches(&request));
		let mut request = request;
		request.agent_id = Some("agent-00000000".to_string());
		assert!(!selector.matches(&request));
		request.agent_id = Some("agent-1b2c3d4e".to_string());
		request.deployment = Some(43);
		assert!(!selector.matches(&request));
	}

	#[test]
	fn parses_policy_file() {
		let yaml = r#"
default:
  policyId: default-deny
  rules: []
selectors:
  - deployment: 42
    agentId: agent-1b2c3d4e
    policy:
      policyId: pod-1
      ttlSeconds: 15
      rules:
        - id: openai
          action: allow
          protocols: [tcp]
          ports: [443]
          sni: ["api.openai.com"]
"#;
		let file: PolicyFile = serde_norway::from_str(yaml).expect("policy file should parse");
		assert_eq!(file.selectors.len(), 1);
		assert!(file.selectors[0].matches(&PolicyRequest {
			deployment: Some(42),
			agent_id: Some("agent-1b2c3d4e".to_string()),
			sandfs_id: None,
			epoch: None,
		}));
	}
}
