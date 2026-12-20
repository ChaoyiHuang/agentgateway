//! Dynamic HTTPS interception certificates signed by an operator CA.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;

use crate::config::MitmConfig;

/// HTTPS interception state: CA issuer, upstream TLS client config and leaf cache.
pub struct Mitm {
	issuer: Issuer<'static, KeyPair>,
	client_config: Arc<rustls::ClientConfig>,
	client_config_h1: Arc<rustls::ClientConfig>,
	leaf_ttl: Duration,
	cache_capacity: usize,
	cache: Mutex<HashMap<String, CachedLeaf>>,
}

struct CachedLeaf {
	config: Arc<rustls::ServerConfig>,
	expires_at: Instant,
}

impl Mitm {
	pub fn new(cfg: &MitmConfig) -> anyhow::Result<Self> {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let ca_cert_pem = std::fs::read_to_string(&cfg.ca_cert_file)
			.with_context(|| format!("read MITM CA certificate {}", cfg.ca_cert_file.display()))?;
		let ca_key_pem = std::fs::read_to_string(&cfg.ca_key_file)
			.with_context(|| format!("read MITM CA key {}", cfg.ca_key_file.display()))?;
		let ca_key = KeyPair::from_pem(&ca_key_pem).context("parse MITM CA private key")?;
		let issuer =
			Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key).context("parse MITM CA certificate")?;

		let loaded = rustls_native_certs::load_native_certs();
		let mut roots = RootCertStore::empty();
		for cert in loaded.certs {
			let _ = roots.add(cert);
		}
		if let Some(path) = &cfg.upstream_ca_cert_file {
			let pem = std::fs::read_to_string(path)
				.with_context(|| format!("read upstream CA certificate {}", path.display()))?;
			for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
				let cert = cert.context("parse upstream CA certificate")?;
				roots
					.add(cert)
					.context("add upstream CA certificate to trust store")?;
			}
		}
		if roots.is_empty() {
			bail!("no root certificates available for upstream TLS verification");
		}
		let client_auth = match (&cfg.client_cert_file, &cfg.client_key_file) {
			(Some(cert_path), Some(key_path)) => {
				let cert_pem = std::fs::read_to_string(cert_path)
					.with_context(|| format!("read upstream client certificate {}", cert_path.display()))?;
				let key_pem = std::fs::read_to_string(key_path)
					.with_context(|| format!("read upstream client key {}", key_path.display()))?;
				let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
					.collect::<Result<Vec<_>, _>>()
					.context("parse upstream client certificate")?;
				if certs.is_empty() {
					bail!("upstream client certificate file contains no certificates");
				}
				let key =
					PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parse upstream client key")?;
				Some((certs, key))
			},
			(None, None) => None,
			_ => bail!("clientCertFile and clientKeyFile must be set together"),
		};
		let build_client_config = |alpn: Vec<Vec<u8>>| -> anyhow::Result<Arc<rustls::ClientConfig>> {
			let builder = rustls::ClientConfig::builder().with_root_certificates(roots.clone());
			let builder = match &client_auth {
				Some((certs, key)) => builder
					.with_client_auth_cert(certs.clone(), key.clone_key())
					.context("build upstream TLS client auth config")?,
				None => builder.with_no_client_auth(),
			};
			let mut config = builder;
			config.alpn_protocols = alpn;
			Ok(Arc::new(config))
		};
		let client_config = build_client_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
		let client_config_h1 = build_client_config(vec![b"http/1.1".to_vec()])?;

		Ok(Self {
			issuer,
			client_config,
			client_config_h1,
			leaf_ttl: cfg.leaf_ttl,
			cache_capacity: cfg.cache_capacity.max(1),
			cache: Mutex::new(HashMap::new()),
		})
	}

	pub fn client_config(&self) -> Arc<rustls::ClientConfig> {
		self.client_config.clone()
	}

	/// HTTP/1.1-only upstream client config, used for Upgrade tunnels.
	pub fn client_config_h1(&self) -> Arc<rustls::ClientConfig> {
		self.client_config_h1.clone()
	}

	/// Server TLS configuration for `sni`, generating and caching a leaf
	/// certificate signed by the configured CA.
	pub fn server_config(&self, sni: &str) -> anyhow::Result<Arc<rustls::ServerConfig>> {
		let host = sni.trim().trim_end_matches('.').to_ascii_lowercase();
		if host.is_empty() {
			bail!("empty SNI host for MITM certificate");
		}
		let now = Instant::now();
		{
			let cache = self.cache.lock().unwrap();
			if let Some(entry) = cache.get(&host)
				&& entry.expires_at > now
			{
				return Ok(entry.config.clone());
			}
		}
		let config = self.build_server_config(&host)?;
		let mut cache = self.cache.lock().unwrap();
		if cache.len() >= self.cache_capacity {
			cache.clear();
		}
		cache.insert(
			host,
			CachedLeaf {
				config: config.clone(),
				// Refresh a little before the leaf expires.
				expires_at: now + self.leaf_ttl,
			},
		);
		Ok(config)
	}

	fn build_server_config(&self, host: &str) -> anyhow::Result<Arc<rustls::ServerConfig>> {
		let key = KeyPair::generate().context("generate leaf key")?;
		let mut params = CertificateParams::new(vec![host.to_string()]).context("leaf SAN")?;
		params.distinguished_name.push(DnType::CommonName, host);
		params.use_authority_key_identifier_extension = true;
		params.key_usages.push(KeyUsagePurpose::DigitalSignature);
		params
			.extended_key_usages
			.push(ExtendedKeyUsagePurpose::ServerAuth);
		let now = OffsetDateTime::now_utc();
		params.not_before = now - time::Duration::minutes(5);
		let ttl_secs = i64::try_from(self.leaf_ttl.as_secs()).unwrap_or(i64::MAX);
		params.not_after = now + time::Duration::seconds(ttl_secs);
		let cert = params
			.signed_by(&key, &self.issuer)
			.context("sign MITM leaf certificate")?;
		let cert_der: CertificateDer<'static> = cert.der().clone();
		let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
		let mut server_config = rustls::ServerConfig::builder()
			.with_no_client_auth()
			.with_single_cert(vec![cert_der], key_der)
			.context("build MITM server config")?;
		server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
		Ok(Arc::new(server_config))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use rcgen::{BasicConstraints, IsCa};
	use std::time::Duration;

	#[test]
	fn issues_and_caches_leaf_certificates() {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let dir = std::env::temp_dir();
		let nonce = format!(
			"sandswap-mitm-test-{}",
			std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.unwrap()
				.as_nanos()
		);
		let ca_cert_path = dir.join(format!("{nonce}-ca.pem"));
		let ca_key_path = dir.join(format!("{nonce}-ca.key"));

		let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
		ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
		ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
		let ca_key = KeyPair::generate().unwrap();
		let ca_cert = ca_params.self_signed(&ca_key).unwrap();
		std::fs::write(&ca_cert_path, ca_cert.pem()).unwrap();
		std::fs::write(&ca_key_path, ca_key.serialize_pem()).unwrap();

		let mitm = Mitm::new(&MitmConfig {
			ca_cert_file: ca_cert_path.clone(),
			ca_key_file: ca_key_path.clone(),
			leaf_ttl: Duration::from_secs(60),
			cache_capacity: 4,
			upstream_ca_cert_file: None,
			client_cert_file: None,
			client_key_file: None,
		})
		.expect("MITM should build");
		let first = mitm.server_config("api.example.com").unwrap();
		let second = mitm.server_config("api.example.com").unwrap();
		assert!(Arc::ptr_eq(&first, &second), "leaf config should be cached");
		let other = mitm.server_config("other.example.com").unwrap();
		assert!(!Arc::ptr_eq(&first, &other));
		let _ = std::fs::remove_file(&ca_cert_path);
		let _ = std::fs::remove_file(&ca_key_path);
	}
}
