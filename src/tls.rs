use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;

#[cfg(not(any(feature = "aws-lc", feature = "ring")))]
compile_error!("at least one TLS crypto provider feature (`aws-lc` or `ring`) must be enabled");

/// Returns the selected `rustls` crypto provider.
///
/// When both `aws-lc` and `ring` are enabled (for example via `--all-features`),
/// `aws-lc` takes precedence deterministically.
pub fn crypto_provider() -> CryptoProvider {
    #[cfg(feature = "aws-lc")]
    {
        rustls::crypto::aws_lc_rs::default_provider()
    }
    #[cfg(all(not(feature = "aws-lc"), feature = "ring"))]
    {
        #[expect(deprecated, reason = "ring is an explicit opt-in alternative to aws-lc")]
        rustls::crypto::ring::default_provider()
    }
}

/// Installs the process-wide default `rustls` crypto provider for crates such as
/// `tokio-tungstenite` that rely on the global default provider.
pub fn install_default_crypto_provider() {
    let _ = crypto_provider().install_default();
}

/// Builds a `rustls::ClientConfig` backed by embedded Mozilla `webpki-roots`
/// so HTTPS works reliably inside `FROM scratch` containers without OS CA files.
pub fn build_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(crypto_provider());
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions are valid for selected crypto provider")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg
}

/// Builds an async HTTP client configured with embedded `webpki-roots` TLS and HTTP/2.
pub fn build_http_client(timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(build_client_config())
        .timeout(timeout)
        .user_agent(concat!("bgp-feeder/", env!("CARGO_PKG_VERSION")))
        .build()
}
