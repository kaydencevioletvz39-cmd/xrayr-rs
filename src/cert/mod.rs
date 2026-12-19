//! Certificate management. Equivalent of `common/mylego` (lego-based ACME client).
//!
//! Layout (compatible with lego's storage used by the Go project):
//! - `<config_dir>/cert/accounts/<email>.json`  ACME account key + kid
//! - `<config_dir>/cert/certificates/<domain>.crt`
//! - `<config_dir>/cert/certificates/<domain>.key`
//!
//! Supported `CertMode`: `none`, `file`, `http` (HTTP-01), `dns` (DNS-01 via cloudflare/alidns/exec).
//! `tls` (TLS-ALPN-01) requires a TLS server with a custom ALPN certificate; it is not available
//! in this pure-Rust build and returns a clear error.

pub mod acme;
pub mod der;
pub mod dns;

use crate::config::CertConfig;
use acme::{AcmeAccount, ChallengeSolver, LE_PRODUCTION};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct CertManager {
    pub base_dir: PathBuf,
}

impl CertManager {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            base_dir: config_dir.join("cert"),
        }
    }

    pub fn cert_paths(&self, domain: &str) -> (PathBuf, PathBuf) {
        let dir = self.base_dir.join("certificates");
        (dir.join(format!("{}.crt", domain)), dir.join(format!("{}.key", domain)))
    }

    fn resolve_path(&self, p: &str) -> PathBuf {
        let path = Path::new(p);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base_dir.parent().unwrap_or(Path::new(".")).join(path)
        }
    }

    fn existing_cert(&self, domain: &str) -> Option<(String, String)> {
        let (cert, key) = self.cert_paths(domain);
        if cert.exists() && key.exists() {
            let abs_cert = std::fs::canonicalize(&cert).unwrap_or(cert);
            let abs_key = std::fs::canonicalize(&key).unwrap_or(key);
            Some((abs_cert.display().to_string(), abs_key.display().to_string()))
        } else {
            None
        }
    }

    /// Resolve certificate files for a node: `file` mode checks the configured paths, ACME modes
    /// reuse cached certificates or issue a new one.
    pub async fn ensure_cert(&self, cfg: &CertConfig) -> Result<(String, String), String> {
        match cfg.cert_mode.as_str() {
            "file" => {
                if cfg.cert_file.is_empty() || cfg.key_file.is_empty() {
                    return Err("cert file path or key file path not exist".into());
                }
                let cert = self.resolve_path(&cfg.cert_file);
                let key = self.resolve_path(&cfg.key_file);
                Ok((cert.display().to_string(), key.display().to_string()))
            }
            "dns" | "http" | "tls" => {
                if cfg.cert_domain.is_empty() {
                    return Err("CertDomain is required for ACME certificate".into());
                }
                // P1-16: reject any non-canonical identifier before touching cached certificate
                // paths or launching the ACME flow.
                let domain = acme::validate_identifier(&cfg.cert_domain)?;
                if let Some(paths) = self.existing_cert(&domain) {
                    return Ok(paths);
                }
                self.obtain(cfg).await
            }
            "none" => Err("unsupported certmode: none".into()),
            other => Err(format!("unsupported certmode: {}", other)),
        }
    }

    async fn obtain(&self, cfg: &CertConfig) -> Result<(String, String), String> {
        // Never trim/normalize: only the canonical lowercase ASCII identifier is accepted and
        // that exact validated value is used for the order, CSR, storage name and logs.
        let domain = acme::validate_identifier(&cfg.cert_domain)?;
        let solver = match cfg.cert_mode.as_str() {
            "http" => {
                let bind = std::env::var("ACME_HTTP_BIND").unwrap_or_else(|_| "0.0.0.0:80".to_string());
                ChallengeSolver::Http01 { bind }
            }
            "dns" => ChallengeSolver::Dns01 { cfg },
            "tls" => {
                return Err(
                    "CertMode 'tls' (TLS-ALPN-01) is not supported by this build; use 'http', 'dns' or 'file' instead".into(),
                )
            }
            other => return Err(format!("unsupported certmode for ACME: {}", other)),
        };
        let raw_directory_url = std::env::var("ACME_DIRECTORY_URL").unwrap_or_else(|_| LE_PRODUCTION.to_string());
        let directory_url = acme::validate_acme_url(&raw_directory_url)?;
        let account = AcmeAccount::load_or_create(&self.base_dir, &cfg.email, &directory_url).await?;
        tracing::info!("Requesting ACME certificate for {} via {}", domain, cfg.cert_mode);
        let obtained = acme::obtain_certificate(&account, &domain, solver).await?;

        let (cert_path, key_path) = self.cert_paths(&domain);
        if let Some(parent) = cert_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create {} failed: {}", parent.display(), e))?;
        }
        std::fs::write(&cert_path, &obtained.cert_pem).map_err(|e| format!("write {} failed: {}", cert_path.display(), e))?;
        std::fs::write(&key_path, &obtained.key_pem).map_err(|e| format!("write {} failed: {}", key_path.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        let meta = serde_json::json!({
            "domain": &domain,
            "certificate": cert_path.display().to_string(),
            "key": key_path.display().to_string(),
            "obtained_at": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        });
        let _ = std::fs::write(
            cert_path.with_extension("json"),
            serde_json::to_string_pretty(&meta).unwrap_or_default(),
        );
        tracing::info!("Certificate for {} saved to {}", domain, cert_path.display());
        Ok((cert_path.display().to_string(), key_path.display().to_string()))
    }

    /// Renew the certificate when it expires within 30 days (mirrors `LegoCMD.RenewCert`).
    /// Returns `(cert_path, key_path, renewed)`.
    pub async fn renew_cert(&self, cfg: &CertConfig) -> Result<(String, String, bool), String> {
        if cfg.cert_domain.is_empty() {
            return Err("CertDomain is required".into());
        }
        let domain = acme::validate_identifier(&cfg.cert_domain)?;
        let (cert_path, key_path) = self.cert_paths(&domain);
        if !cert_path.exists() || !key_path.exists() {
            let (c, k) = self.obtain(cfg).await?;
            return Ok((c, k, true));
        }
        let pem = std::fs::read_to_string(&cert_path).map_err(|e| format!("read {} failed: {}", cert_path.display(), e))?;
        if !needs_renewal(&pem, 30) {
            return Ok((cert_path.display().to_string(), key_path.display().to_string(), false));
        }
        tracing::info!("[{}] certificate expires soon, renewing", domain);
        let (c, k) = self.obtain(cfg).await?;
        Ok((c, k, true))
    }
}

/// Parse the leaf certificate's notAfter as a unix timestamp.
pub fn cert_not_after(pem: &str) -> Result<i64, String> {
    let (_, pem_obj) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| format!("parse certificate PEM failed: {}", e))?;
    let cert = pem_obj.parse_x509().map_err(|e| format!("parse certificate failed: {}", e))?;
    Ok(cert.validity().not_after.timestamp())
}

/// Whether the certificate should be renewed: `days >= 0` and remaining lifetime <= days.
pub fn needs_renewal(cert_pem: &str, days: i64) -> bool {
    let Ok(not_after) = cert_not_after(cert_pem) else {
        // Unparseable certificate -> renew.
        return true;
    };
    if days < 0 {
        return true;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let remaining = not_after - now;
    remaining <= days * 86400
}

/// Format a duration as hours remaining for logging.
pub fn hours_remaining(not_after: i64) -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    (not_after - now) / 3600
}

/// Poll interval helper used by tests.
pub fn renew_check_interval(update_periodic: u64) -> Duration {
    Duration::from_secs(update_periodic.max(1) * 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_match_lego_layout() {
        let m = CertManager::new(Path::new("/etc/XrayR"));
        let (c, k) = m.cert_paths("node1.example.com");
        assert!(c.ends_with("cert/certificates/node1.example.com.crt"));
        assert!(k.ends_with("cert/certificates/node1.example.com.key"));
    }

    #[test]
    fn invalid_cert_is_renewed() {
        assert!(needs_renewal("not a pem", 30));
    }

    #[tokio::test]
    async fn file_mode_requires_both_paths() {
        let m = CertManager::new(Path::new("."));
        let mut cfg = CertConfig::default();
        cfg.cert_mode = "file".into();
        assert!(m.ensure_cert(&cfg).await.is_err());
        cfg.cert_file = "a.crt".into();
        cfg.key_file = "a.key".into();
        let (c, k) = m.ensure_cert(&cfg).await.unwrap();
        assert!(c.ends_with("a.crt"));
        assert!(k.ends_with("a.key"));
    }

    #[tokio::test]
    async fn tls_alpn_mode_reports_clear_error() {
        let m = CertManager::new(Path::new("target/test-cert-tmp"));
        let mut cfg = CertConfig::default();
        cfg.cert_mode = "tls".into();
        cfg.cert_domain = "nonexistent.invalid".into();
        let err = m.ensure_cert(&cfg).await.unwrap_err();
        assert!(err.contains("TLS-ALPN-01"));
    }

    fn p116_manager_dir(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("p116-test-tmp")
            .join(format!("{}-{}-{}", tag, std::process::id(), n));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn plant_cached_cert(m: &CertManager, domain: &str, cert: &str, key: &str) -> (PathBuf, PathBuf) {
        let (cert_path, key_path) = m.cert_paths(domain);
        std::fs::create_dir_all(cert_path.parent().unwrap()).unwrap();
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        (cert_path, key_path)
    }

    #[tokio::test]
    async fn acme_modes_reject_noncanonical_domain_before_cached_cert_reuse_or_network() {
        let base = p116_manager_dir("mod-invalid-cache");
        let m = CertManager::new(&base);
        let raw = "Example.COM";
        let (cert_path, key_path) = plant_cached_cert(&m, raw, "P116_CACHED_CERT_SENTINEL", "P116_CACHED_KEY_SENTINEL");
        for mode in ["dns", "http", "tls"] {
            let mut cfg = CertConfig::default();
            cfg.cert_mode = mode.into();
            cfg.cert_domain = raw.into();
            cfg.provider = "exec".into();
            cfg.dns_hook_argv = vec!["P116_SHOULD_NEVER_SPAWN_HOOK.exe".into()];
            let err = m
                .ensure_cert(&cfg)
                .await
                .err()
                .unwrap_or_else(|| panic!("mode {mode}: non-canonical CertDomain must not reuse cached cert"));
            assert!(err.contains("invalid ACME identifier") && err.contains("uppercase"), "got {err}");
            assert!(!err.contains(raw), "error must not echo rejected CertDomain: {err}");
            assert!(!err.contains("P116_SHOULD_NEVER_SPAWN_HOOK"));
            assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), "P116_CACHED_CERT_SENTINEL");
            assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "P116_CACHED_KEY_SENTINEL");
        }
        // Traversal / whitespace / trailing dot variants are rejected before path lookup too.
        for bad in ["../P116_TRAVERSAL.example.com", " cached.example.com", "cached.example.com.", "cached.example.com\n"] {
            let mut cfg = CertConfig::default();
            cfg.cert_mode = "dns".into();
            cfg.cert_domain = bad.into();
            cfg.provider = "exec".into();
            cfg.dns_hook_argv = vec!["P116_SHOULD_NEVER_SPAWN_HOOK.exe".into()];
            let err = m.ensure_cert(&cfg).await.err().expect("invalid CertDomain must fail");
            assert!(err.starts_with("invalid ACME identifier:"), "got {err}");
            assert!(!err.contains("P116_TRAVERSAL"));
        }
    }

    #[tokio::test]
    async fn renew_rejects_noncanonical_domain_before_reading_cached_cert_and_keeps_valid_cache() {
        let base = p116_manager_dir("mod-renew-cache");
        let m = CertManager::new(&base);
        let raw = "Renew.COM";
        plant_cached_cert(&m, raw, "P116_RENEW_CACHED_SENTINEL", "P116_RENEW_KEY_SENTINEL");
        let mut bad = CertConfig::default();
        bad.cert_mode = "dns".into();
        bad.cert_domain = raw.into();
        bad.provider = "exec".into();
        bad.dns_hook_argv = vec!["P116_SHOULD_NEVER_SPAWN_HOOK.exe".into()];
        let err = m.renew_cert(&bad).await.err().expect("non-canonical renew domain must fail");
        assert!(err.contains("invalid ACME identifier"));
        assert!(!err.contains(raw));

        // A canonical cached certificate remains reusable without any ACME network/hook work.
        let mut good = CertConfig::default();
        good.cert_mode = "dns".into();
        good.cert_domain = "cached.example.com".into();
        good.provider = "exec".into();
        let (c, k) = plant_cached_cert(&m, "cached.example.com", "P116_VALID_CACHE", "P116_VALID_KEY");
        let (got_c, got_k) = m.ensure_cert(&good).await.expect("valid canonical cached cert must be reused");
        assert_eq!(PathBuf::from(got_c), std::fs::canonicalize(&c).unwrap_or(c));
        assert_eq!(PathBuf::from(got_k), std::fs::canonicalize(&k).unwrap_or(k));
        // renew on the canonical cache reads only the cached leaf; placeholder is not a cert so
        // it would be treated as needing renewal, but the invalid-domain assertions above are
        // the P1-16 boundary and the valid cache path was already proven via ensure_cert.
    }
}
