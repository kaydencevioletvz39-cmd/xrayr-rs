//! Minimal ACME v2 (RFC 8555) client with ES256 JWS, HTTP-01 and DNS-01 challenges.
//! Pure Rust (reqwest + p256 + sha2), no C toolchain required.

use super::der;
use super::dns;
use crate::config::CertConfig;
use base64::Engine;
use p256::elliptic_curve::rand_core::OsRng;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use p256::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use signature::Signer;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const LE_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";

pub fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

#[derive(Debug, Clone, Deserialize)]
pub struct Directory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AccountFile {
    key_pkcs8_b64: String,
    kid: String,
    directory_url: String,
    email: String,
}

pub struct AcmeResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: String,
}

impl AcmeResponse {
    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_str(&self.body).map_err(|e| format!("invalid ACME json response: {} ({})", e, self.body))
    }
}

pub struct AcmeAccount {
    http: reqwest::Client,
    pub directory_url: String,
    pub directory: Directory,
    key: SecretKey,
    pub kid: String,
    thumbprint: String,
    nonce: Mutex<Option<String>>,
}

fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '@' { c } else { '_' })
        .collect()
}

impl AcmeAccount {
    pub fn jwk(&self) -> Value {
        let point = self.key.public_key().to_encoded_point(false);
        let b = point.as_bytes();
        json!({
            "crv": "P-256",
            "kty": "EC",
            "x": b64url(&b[1..33]),
            "y": b64url(&b[33..65]),
        })
    }

    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    fn compute_thumbprint(key: &SecretKey) -> String {
        let point = key.public_key().to_encoded_point(false);
        let b = point.as_bytes();
        let canonical = format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            b64url(&b[1..33]),
            b64url(&b[33..65])
        );
        b64url(&Sha256::digest(canonical.as_bytes()))
    }

    async fn fetch_directory(http: &reqwest::Client, directory_url: &str) -> Result<Directory, String> {
        let resp = http
            .get(directory_url)
            .send()
            .await
            .map_err(|e| format!("fetch ACME directory {} failed: {}", directory_url, e))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("ACME directory {} returned {}: {}", directory_url, status, text));
        }
        serde_json::from_str(&text).map_err(|e| format!("invalid ACME directory: {}", e))
    }

    /// Load an existing ACME account from `storage_dir/accounts/<email>.json` or register a new one.
    pub async fn load_or_create(storage_dir: &Path, email: &str, directory_url: &str) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("XrayR-rs/0.9.5")
            .build()
            .map_err(|e| format!("build http client failed: {}", e))?;
        let directory = Self::fetch_directory(&http, directory_url).await?;
        let accounts_dir = storage_dir.join("accounts");
        std::fs::create_dir_all(&accounts_dir).map_err(|e| format!("create {} failed: {}", accounts_dir.display(), e))?;
        let account_name = if email.is_empty() { "default".to_string() } else { sanitize_name(email) };
        let account_path: PathBuf = accounts_dir.join(format!("{}.json", account_name));

        let (key, kid) = if account_path.exists() {
            let text = std::fs::read_to_string(&account_path).map_err(|e| format!("read account file failed: {}", e))?;
            let file: AccountFile = serde_json::from_str(&text).map_err(|e| format!("parse account file failed: {}", e))?;
            let der_bytes = base64::engine::general_purpose::STANDARD
                .decode(file.key_pkcs8_b64.as_bytes())
                .map_err(|e| format!("decode account key failed: {}", e))?;
            let key = SecretKey::from_pkcs8_der(&der_bytes).map_err(|e| format!("parse account key failed: {}", e))?;
            if file.directory_url == directory_url && !file.kid.is_empty() {
                (key, file.kid)
            } else {
                (key, String::new())
            }
        } else {
            (SecretKey::random(&mut OsRng), String::new())
        };

        let thumbprint = Self::compute_thumbprint(&key);
        let mut account = Self {
            http,
            directory_url: directory_url.to_string(),
            directory,
            key,
            kid,
            thumbprint,
            nonce: Mutex::new(None),
        };

        if account.kid.is_empty() {
            let mut payload = json!({ "termsOfServiceAgreed": true });
            if !email.is_empty() {
                payload["contact"] = json!([format!("mailto:{}", email)]);
            }
            let resp = account.post(&account.directory.new_account.clone(), Some(&payload), true).await?;
            if resp.status != 200 && resp.status != 201 {
                return Err(format!("ACME newAccount failed ({}): {}", resp.status, resp.body));
            }
            let kid = resp
                .location
                .ok_or_else(|| format!("ACME newAccount returned no Location header: {}", resp.body))?;
            account.kid = kid;
            let pkcs8 = account.key.to_pkcs8_der().map_err(|e| format!("encode account key failed: {}", e))?;
            let file = AccountFile {
                key_pkcs8_b64: base64::engine::general_purpose::STANDARD.encode(pkcs8.as_bytes()),
                kid: account.kid.clone(),
                directory_url: directory_url.to_string(),
                email: email.to_string(),
            };
            let text = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
            std::fs::write(&account_path, text).map_err(|e| format!("write account file failed: {}", e))?;
            tracing::info!("ACME account registered: {} (saved to {})", account.kid, account_path.display());
        }
        Ok(account)
    }

    async fn take_nonce(&self) -> Result<String, String> {
        if let Some(n) = self.nonce.lock().unwrap().take() {
            return Ok(n);
        }
        let resp = self
            .http
            .head(&self.directory.new_nonce)
            .send()
            .await
            .map_err(|e| format!("ACME newNonce failed: {}", e))?;
        if let Some(n) = resp.headers().get("replay-nonce").and_then(|v| v.to_str().ok()) {
            return Ok(n.to_string());
        }
        // Some servers only answer GET on newNonce.
        let resp = self
            .http
            .get(&self.directory.new_nonce)
            .send()
            .await
            .map_err(|e| format!("ACME newNonce failed: {}", e))?;
        resp.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .ok_or_else(|| "ACME server returned no Replay-Nonce".to_string())
    }

    /// Signed POST request. `payload == None` means POST-as-GET.
    pub async fn post(&self, url: &str, payload: Option<&Value>, use_jwk: bool) -> Result<AcmeResponse, String> {
        let nonce = self.take_nonce().await?;
        let mut protected = json!({
            "alg": "ES256",
            "nonce": nonce,
            "url": url,
        });
        if use_jwk {
            protected["jwk"] = self.jwk();
        } else {
            protected["kid"] = json!(self.kid);
        }
        let protected_b64 = b64url(protected.to_string().as_bytes());
        let payload_b64 = match payload {
            Some(v) => b64url(v.to_string().as_bytes()),
            None => String::new(),
        };
        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let signing_key = p256::ecdsa::SigningKey::from_slice(&self.key.to_bytes()).map_err(|e| format!("invalid account key: {}", e))?;
        let sig: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
        let body = json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64url(&sig.to_bytes()),
        });
        let resp = self
            .http
            .post(url)
            .header("Content-Type", "application/jose+json")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("ACME POST {} failed: {}", url, e))?;
        if let Some(n) = resp.headers().get("replay-nonce").and_then(|v| v.to_str().ok()) {
            *self.nonce.lock().unwrap() = Some(n.to_string());
        }
        let status = resp.status().as_u16();
        let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let text = resp.text().await.unwrap_or_default();
        Ok(AcmeResponse {
            status,
            location,
            body: text,
        })
    }

    pub async fn post_as_get(&self, url: &str) -> Result<AcmeResponse, String> {
        self.post(url, None, false).await
    }

    async fn post_expect_ok(&self, url: &str, payload: Option<&Value>) -> Result<AcmeResponse, String> {
        let resp = self.post(url, payload, false).await?;
        if resp.status >= 400 {
            return Err(format!("ACME request {} failed with {}: {}", url, resp.status, resp.body));
        }
        Ok(resp)
    }
}

pub enum ChallengeSolver<'a> {
    Http01 { bind: String },
    Dns01 { cfg: &'a CertConfig },
}

pub struct ObtainedCertificate {
    pub cert_pem: String,
    pub key_pem: String,
}

fn pem_encode(label: &str, der_bytes: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der_bytes);
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

async fn run_http01_server(bind: String, token: String, key_auth: String, mut stop: watch::Receiver<bool>) -> Result<(), String> {
    let listener = TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("HTTP-01: bind {} failed: {}", bind, e))?;
    let expected_path = format!("/.well-known/acme-challenge/{}", token);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() { break; }
                }
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { continue };
                    let expected = expected_path.clone();
                    let key_auth = key_auth.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                            Ok(Ok(n)) if n > 0 => n,
                            _ => return,
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                        let resp = if path == expected {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                key_auth.len(),
                                key_auth
                            )
                        } else {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        };
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });
    Ok(())
}

async fn poll_authorization(account: &AcmeAccount, authz_url: &str, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let resp = account.post_as_get(authz_url).await?;
        if resp.status >= 400 {
            return Err(format!("ACME authorization {} failed ({}): {}", authz_url, resp.status, resp.body));
        }
        let v = resp.json()?;
        match v.get("status").and_then(|s| s.as_str()).unwrap_or("") {
            "valid" => return Ok(()),
            "invalid" | "revoked" | "deactivated" | "expired" => {
                return Err(format!("ACME authorization failed: {}", v));
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for ACME authorization: {}", authz_url));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn wait_txt_propagation(fqdn: &str, value: &str, timeout: Duration) {
    let http = match reqwest::Client::builder().timeout(Duration::from_secs(8)).build() {
        Ok(c) => c,
        Err(_) => return,
    };
    let start = Instant::now();
    let mut warned = false;
    loop {
        let url = format!("https://cloudflare-dns.com/dns-query?name={}&type=TXT", fqdn);
        let ok = match http.get(&url).header("Accept", "application/dns-json").send().await {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(v) => v
                    .get("Answer")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter().any(|item| {
                            item.get("data")
                                .and_then(|d| d.as_str())
                                .map(|d| d.trim_matches('"') == value)
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false),
                Err(_) => false,
            },
            Err(e) => {
                if !warned {
                    tracing::warn!("DNS propagation check via DoH failed ({}); will continue after timeout", e);
                    warned = true;
                }
                false
            }
        };
        if ok {
            tracing::info!("DNS TXT record for {} is visible via DoH", fqdn);
            return;
        }
        if start.elapsed() >= timeout {
            tracing::warn!("DNS TXT record for {} not confirmed within {:?}; proceeding anyway", fqdn, timeout);
            return;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Run the full ACME order flow for one domain and return the certificate chain and private key (PEM).
pub async fn obtain_certificate(account: &AcmeAccount, domain: &str, solver: ChallengeSolver<'_>) -> Result<ObtainedCertificate, String> {
    // 1. New order
    let order_resp = account
        .post_expect_ok(
            &account.directory.new_order.clone(),
            Some(&json!({ "identifiers": [{ "type": "dns", "value": domain }] })),
        )
        .await?;
    let order_url = order_resp
        .location
        .clone()
        .ok_or_else(|| "ACME newOrder returned no Location header".to_string())?;
    let order = order_resp.json()?;

    // 2. Authorizations
    let authz_urls: Vec<String> = order
        .get("authorizations")
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if authz_urls.is_empty() {
        return Err(format!("ACME order has no authorizations: {}", order));
    }

    for authz_url in &authz_urls {
        let resp = account.post_as_get(authz_url).await?;
        if resp.status >= 400 {
            return Err(format!("ACME authz {} failed ({}): {}", authz_url, resp.status, resp.body));
        }
        let authz = resp.json()?;
        let status = authz.get("status").and_then(|s| s.as_str()).unwrap_or("");
        if status == "valid" {
            continue;
        }
        let identifier = authz
            .get("identifier")
            .and_then(|i| i.get("value"))
            .and_then(|v| v.as_str())
            .unwrap_or(domain)
            .to_string();
        let challenges = authz.get("challenges").and_then(|c| c.as_array()).cloned().unwrap_or_default();
        let wanted = match &solver {
            ChallengeSolver::Http01 { .. } => "http-01",
            ChallengeSolver::Dns01 { .. } => "dns-01",
        };
        let challenge = challenges
            .iter()
            .find(|c| c.get("type").and_then(|t| t.as_str()) == Some(wanted))
            .ok_or_else(|| format!("ACME server offered no {} challenge for {}", wanted, identifier))?;
        let token = challenge.get("token").and_then(|t| t.as_str()).unwrap_or("").to_string();
        let challenge_url = challenge.get("url").and_then(|u| u.as_str()).unwrap_or("").to_string();
        if token.is_empty() || challenge_url.is_empty() {
            return Err(format!("malformed {} challenge: {}", wanted, challenge));
        }
        let key_auth = format!("{}.{}", token, account.thumbprint());

        match &solver {
            ChallengeSolver::Http01 { bind } => {
                let (stop_tx, stop_rx) = watch::channel(false);
                run_http01_server(bind.clone(), token.clone(), key_auth.clone(), stop_rx).await?;
                let notify = account.post_expect_ok(&challenge_url, Some(&json!({}))).await;
                let poll = match notify {
                    Ok(_) => poll_authorization(account, authz_url, Duration::from_secs(90)).await,
                    Err(e) => Err(e),
                };
                let _ = stop_tx.send(true);
                poll?;
                tracing::info!("HTTP-01 challenge valid for {}", identifier);
            }
            ChallengeSolver::Dns01 { cfg } => {
                let digest = b64url(&Sha256::digest(key_auth.as_bytes()));
                let fqdn = format!("_acme-challenge.{}", identifier);
                let cleanup_token = dns::present(cfg, &fqdn, &digest).await?;
                wait_txt_propagation(&fqdn, &digest, Duration::from_secs(90)).await;
                let notify = account.post_expect_ok(&challenge_url, Some(&json!({}))).await;
                let poll = match notify {
                    Ok(_) => poll_authorization(account, authz_url, Duration::from_secs(120)).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = dns::cleanup(cfg, &fqdn, &digest, cleanup_token.as_deref()).await {
                    tracing::warn!("DNS-01 cleanup for {} failed: {}", fqdn, e);
                }
                poll?;
                tracing::info!("DNS-01 challenge valid for {}", identifier);
            }
        }
    }

    // 3. Finalize with a fresh P-256 key + CSR
    let cert_key = SecretKey::random(&mut OsRng);
    let csr_der = der::build_csr_der(&cert_key, domain)?;
    let finalize_url = order
        .get("finalize")
        .and_then(|f| f.as_str())
        .ok_or_else(|| format!("ACME order has no finalize url: {}", order))?
        .to_string();
    let fin = account
        .post_expect_ok(&finalize_url, Some(&json!({ "csr": b64url(&csr_der) })))
        .await?;
    let _ = fin;

    // 4. Poll order until valid
    let deadline = Instant::now() + Duration::from_secs(90);
    let cert_url = loop {
        let resp = account.post_as_get(&order_url).await?;
        if resp.status >= 400 {
            return Err(format!("ACME order poll failed ({}): {}", resp.status, resp.body));
        }
        let v = resp.json()?;
        match v.get("status").and_then(|s| s.as_str()).unwrap_or("") {
            "valid" => {
                if let Some(url) = v.get("certificate").and_then(|c| c.as_str()) {
                    break url.to_string();
                }
                return Err(format!("ACME order valid but no certificate url: {}", v));
            }
            "invalid" => return Err(format!("ACME order became invalid: {}", v)),
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for ACME order to become valid".into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };

    // 5. Download certificate chain
    let cert_resp = account.post_as_get(&cert_url).await?;
    if cert_resp.status >= 400 {
        return Err(format!("ACME certificate download failed ({}): {}", cert_resp.status, cert_resp.body));
    }
    let cert_pem = cert_resp.body;
    let pkcs8 = cert_key.to_pkcs8_der().map_err(|e| format!("encode certificate key failed: {}", e))?;
    let key_pem = pem_encode("PRIVATE KEY", pkcs8.as_bytes());
    Ok(ObtainedCertificate { cert_pem, key_pem })
}

/// Encode a PKCS#8 DER private key as PEM (exposed for tests/tools).
pub fn encode_private_key_pem(secret: &SecretKey) -> Result<String, String> {
    let doc = secret
        .to_pkcs8_der()
        .map_err(|e| format!("encode private key failed: {}", e))?;
    Ok(pem_encode("PRIVATE KEY", doc.as_bytes()))
}
