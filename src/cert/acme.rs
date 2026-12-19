//! Minimal ACME v2 (RFC 8555) client with ES256 JWS, HTTP-01 and DNS-01 challenges.
//! Pure Rust (reqwest + p256 + sha2), no C toolchain required.
//!
//! P1-16 security hardening:
//! - identifiers are canonical lowercase ASCII LDH names only (no uppercase, trailing dot,
//!   raw Unicode/IDN, underscore, whitespace or control characters); wildcard is only an exact
//!   leftmost `*.` label over a valid base name;
//! - every directory/server-provided URL is validated as a clean HTTPS URL before use, and
//!   production clients have redirect following disabled (`Policy::none`);
//! - server-returned authorization identifiers and challenge tokens are re-validated before
//!   any FQDN/hook/HTTP-01 state is built;
//! - errors/logs never include raw response bodies, server-provided Values, transport error
//!   Display strings (which may embed URLs), account key material or DNS hook argv/tokens.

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

const DNS01_LABEL_PREFIX: &str = "_acme-challenge.";
const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;

pub fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

// ---------------------------------------------------------------------------
// P1-16 identifier / token / URL validation
// ---------------------------------------------------------------------------

fn validate_hostname_text(host: &str, what: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err(format!("invalid {}: empty name", what));
    }
    if host.len() > MAX_DNS_NAME_LEN {
        return Err(format!("invalid {}: name exceeds 253 characters", what));
    }
    if !host.is_ascii() {
        return Err(format!(
            "invalid {}: raw non-ASCII/Unicode is not accepted (IDN must be supplied as a lowercase ASCII punycode A-label)",
            what
        ));
    }
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!(
            "invalid {}: uppercase is not accepted; use canonical lowercase ASCII",
            what
        ));
    }
    if host.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(format!("invalid {}: whitespace and control characters are forbidden", what));
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(format!(
            "invalid {}: leading/trailing dots and the trailing root dot are not accepted",
            what
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("invalid {}: at least two DNS labels are required", what));
    }
    for label in labels {
        if label.is_empty() {
            return Err(format!("invalid {}: empty label ('..') is forbidden", what));
        }
        if label.len() > MAX_DNS_LABEL_LEN {
            return Err(format!("invalid {}: label exceeds 63 characters", what));
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(format!("invalid {}: label must not start or end with a hyphen", what));
        }
        if !bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-') {
            return Err(format!(
                "invalid {}: labels may contain only lowercase ASCII a-z, digits and interior hyphens",
                what
            ));
        }
    }
    Ok(())
}

/// Validate an ACME order/CSR identifier strictly and return its canonical (already lowercase)
/// form. No normalization is performed: uppercase, trailing dot, whitespace, raw Unicode/IDN,
/// underscore, empty labels and misplaced wildcards are rejected with a safe category error.
/// A wildcard is only the complete leftmost `*.` label followed by a valid base name with at
/// least two labels (for example `*.example.com`, never `*`, `*.com`, `*.*.example.com` or
/// `www.*.example.com`). Lowercase ASCII punycode A-labels (`xn--...`) are ordinary LDH labels.
pub fn validate_identifier(input: &str) -> Result<String, String> {
    if input.is_empty() {
        return Err("invalid ACME identifier: empty value".to_string());
    }
    if input.len() > MAX_DNS_NAME_LEN {
        return Err("invalid ACME identifier: name exceeds 253 characters".to_string());
    }
    if !input.is_ascii() {
        return Err(
            "invalid ACME identifier: raw non-ASCII/Unicode is not accepted (IDN must be supplied as a lowercase ASCII punycode A-label)"
                .to_string(),
        );
    }
    if input.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("invalid ACME identifier: uppercase is not accepted; use canonical lowercase ASCII".to_string());
    }
    if input.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err("invalid ACME identifier: whitespace and control characters are forbidden".to_string());
    }
    let host = if let Some(rest) = input.strip_prefix("*.") {
        if rest.contains('*') {
            return Err("invalid ACME identifier: wildcard is allowed only as the single leftmost '*.' label".to_string());
        }
        if rest.is_empty() {
            return Err("invalid ACME identifier: wildcard requires a base domain".to_string());
        }
        rest
    } else {
        if input.contains('*') {
            return Err("invalid ACME identifier: wildcard is allowed only as the complete leftmost '*.' label".to_string());
        }
        input
    };
    validate_hostname_text(host, "ACME identifier")?;
    Ok(input.to_string())
}

/// Validate a server-returned authorization identifier and require it to be exactly the
/// expected canonical identifier. For a wildcard order RFC 8555 §7.1.3 defines the
/// authorization identifier without the `*.` prefix, so the caller passes the validated base
/// name as `expected`.
fn match_authorization_identifier(raw: &str, expected: &str) -> Result<String, String> {
    let canonical = validate_identifier(raw).map_err(|e| format!("ACME authorization identifier rejected: {}", e))?;
    if canonical != expected {
        return Err("ACME authorization identifier does not match the requested identifier".to_string());
    }
    Ok(canonical)
}

/// Validate a DNS-01 FQDN produced by `_acme-challenge.` + validated authorization base name.
/// The `_` is allowed only in the exact lowercase `_acme-challenge.` prefix; every following
/// label is a canonical lowercase LDH label and the complete FQDN is at most 253 characters.
pub(crate) fn validate_dns01_fqdn(fqdn: &str) -> Result<String, String> {
    if fqdn.len() > MAX_DNS_NAME_LEN {
        return Err("invalid DNS-01 FQDN: name exceeds 253 characters".to_string());
    }
    if !fqdn.is_ascii() {
        return Err("invalid DNS-01 FQDN: raw non-ASCII/Unicode is not accepted".to_string());
    }
    if fqdn.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("invalid DNS-01 FQDN: uppercase is not accepted; use canonical lowercase ASCII".to_string());
    }
    if fqdn.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err("invalid DNS-01 FQDN: whitespace and control characters are forbidden".to_string());
    }
    let Some(host) = fqdn.strip_prefix(DNS01_LABEL_PREFIX) else {
        return Err("invalid DNS-01 FQDN: expected the exact lowercase '_acme-challenge.' prefix".to_string());
    };
    validate_hostname_text(host, "DNS-01 FQDN")?;
    Ok(fqdn.to_string())
}

/// Build and validate the DNS-01 TXT record owner name for a validated canonical
/// authorization base name (no wildcard prefix). The final joined name must be <= 253 chars.
pub(crate) fn build_dns01_fqdn(authz_base_name: &str) -> Result<String, String> {
    validate_hostname_text(authz_base_name, "DNS-01 authorization name")?;
    let fqdn = format!("{}{}", DNS01_LABEL_PREFIX, authz_base_name);
    validate_dns01_fqdn(&fqdn)
}

/// RFC 8555 challenge token: non-empty unpadded base64url characters only, decodable to at
/// least 128 bits (16 bytes). Validation happens before key-authorization/path/hook creation.
pub fn validate_challenge_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("invalid ACME challenge token: empty".to_string());
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid ACME challenge token: only unpadded base64url characters are allowed".to_string());
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .map_err(|_| "invalid ACME challenge token: not valid unpadded base64url".to_string())?;
    if decoded.len() < 16 {
        return Err("invalid ACME challenge token: fewer than 128 bits of entropy".to_string());
    }
    Ok(())
}

/// Strict HTTPS URL validation/canonicalization for the ACME directory and every URL obtained
/// from ACME responses. Returns the canonical serialized URL; errors contain only a fixed
/// category and never echo the input (which may contain userinfo, query canaries or tokens).
///
/// Accepted: `https://` with any ASCII case of the scheme (canonicalized to lowercase by the
/// parser), a non-empty host, optional non-default port, path/query. Rejected: any other
/// scheme (including all `http` spellings), raw whitespace/control/non-ASCII/backslash,
/// fragments (`#`), userinfo including an empty `@`, missing/malformed host.
pub fn validate_acme_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("ACME URL rejected: empty URL".to_string());
    }
    if raw
        .chars()
        .any(|c| !c.is_ascii() || c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err("ACME URL rejected: whitespace, control, non-ASCII or backslash characters are forbidden".to_string());
    }
    if raw.contains('#') {
        return Err("ACME URL rejected: fragments are forbidden".to_string());
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err("ACME URL rejected: expected an absolute https URL".to_string());
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("ACME URL rejected: only the https scheme is allowed".to_string());
    }
    let authority_end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("ACME URL rejected: host is required".to_string());
    }
    if authority.contains('@') {
        return Err("ACME URL rejected: userinfo is forbidden".to_string());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| "ACME URL rejected: malformed URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err("ACME URL rejected: only the https scheme is allowed".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("ACME URL rejected: userinfo is forbidden".to_string());
    }
    if parsed.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return Err("ACME URL rejected: host is required".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("ACME URL rejected: fragments are forbidden".to_string());
    }
    Ok(parsed.as_str().to_string())
}

// ---------------------------------------------------------------------------
// ACME data types (Debug deliberately redacted/absent)
// ---------------------------------------------------------------------------

#[derive(Clone, Deserialize)]
pub struct Directory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
}

#[derive(Serialize, Deserialize)]
struct AccountFile {
    key_pkcs8_b64: String,
    kid: String,
    directory_url: String,
    email: String,
}

/// Never expose the PKCS#8 account key, account URL/kid, directory URL or email through Debug.
impl std::fmt::Debug for AccountFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountFile")
            .field("key_pkcs8_b64", &"<redacted>")
            .field("kid", &"<redacted>")
            .field("directory_url", &"<redacted>")
            .field("email", &"<redacted>")
            .finish()
    }
}

pub struct AcmeResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: String,
}

impl AcmeResponse {
    /// Parse the stored body. Errors are a fixed category: neither the raw body nor the
    /// serde_json error detail (which can embed server-controlled text) is returned.
    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_str(&self.body).map_err(|_| "invalid ACME JSON response".to_string())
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
    /// P1-16 local-verification hook only. Absent from production builds; even in test/test-utils
    /// builds it is set only by an explicit method on this account, never by env/config.
    #[cfg(any(test, feature = "test-utils"))]
    test_skip_dns_propagation_wait: std::sync::atomic::AtomicBool,
}

fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '@' { c } else { '_' })
        .collect()
}

/// Map a reqwest error to a fixed category. Its Display/Debug/source can contain the request
/// URL (signed provider queries, account URLs) and is never rendered into our errors/logs.
fn transport_error_category(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() || e.is_decode() {
        "body"
    } else {
        "transport"
    }
}

fn is_success_status(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Production ACME client builder. Redirect following is always disabled: a 3xx response is
/// never followed, so HTTPS-to-HTTP downgrade or credential-redirect ambiguity is impossible.
/// This builder is also the base for the cfg(test)/test-utils trusted-root injection; there is
/// no production environment variable or configuration bypass.
fn production_client_builder(timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("XrayR-rs/0.9.7")
        .redirect(reqwest::redirect::Policy::none())
}

fn production_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    production_client_builder(timeout)
        .build()
        .map_err(|_| "ACME HTTP client initialization failed".to_string())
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
        let directory_url = validate_acme_url(directory_url)?;
        let resp = http
            .get(&directory_url)
            .send()
            .await
            .map_err(|e| format!("ACME directory fetch failed ({})", transport_error_category(&e)))?;
        let status = resp.status().as_u16();
        if !is_success_status(status) {
            return Err(format!("ACME directory request failed (HTTP {})", status));
        }
        let text = resp
            .text()
            .await
            .map_err(|e| format!("ACME directory response read failed ({})", transport_error_category(&e)))?;
        let directory: Directory =
            serde_json::from_str(&text).map_err(|_| "invalid ACME directory JSON".to_string())?;
        let new_nonce =
            validate_acme_url(&directory.new_nonce).map_err(|e| format!("ACME directory newNonce rejected: {}", e))?;
        let new_account =
            validate_acme_url(&directory.new_account).map_err(|e| format!("ACME directory newAccount rejected: {}", e))?;
        let new_order =
            validate_acme_url(&directory.new_order).map_err(|e| format!("ACME directory newOrder rejected: {}", e))?;
        Ok(Directory {
            new_nonce,
            new_account,
            new_order,
        })
    }

    /// Load an existing ACME account from `storage_dir/accounts/<email>.json` or register a new one.
    /// The directory URL is validated before any HTTP client is built or network request is made.
    pub async fn load_or_create(storage_dir: &Path, email: &str, directory_url: &str) -> Result<Self, String> {
        let directory_url = validate_acme_url(directory_url)?;
        let http = production_http_client(Duration::from_secs(30))?;
        Self::load_or_create_with_http(storage_dir, email, &directory_url, http).await
    }

    /// P1-16 local test hook: production client builder (including `Policy::none`) plus one
    /// caller-supplied trusted root certificate. Compiled only for unit tests or the explicit
    /// non-default `test-utils` feature; production builds have no environment/config bypass.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn load_or_create_with_trusted_root_for_test(
        storage_dir: &Path,
        email: &str,
        directory_url: &str,
        trusted_root_pem: &[u8],
    ) -> Result<Self, String> {
        let directory_url = validate_acme_url(directory_url)?;
        let root = reqwest::Certificate::from_pem(trusted_root_pem)
            .map_err(|_| "invalid trusted local test root certificate".to_string())?;
        let http = production_client_builder(Duration::from_secs(30))
            .add_root_certificate(root)
            .build()
            .map_err(|_| "ACME local test HTTP client initialization failed".to_string())?;
        Self::load_or_create_with_http(storage_dir, email, &directory_url, http).await
    }

    async fn load_or_create_with_http(
        storage_dir: &Path,
        email: &str,
        directory_url: &str,
        http: reqwest::Client,
    ) -> Result<Self, String> {
        let directory_url = validate_acme_url(directory_url)?;
        let directory = Self::fetch_directory(&http, &directory_url).await?;
        let accounts_dir = storage_dir.join("accounts");
        std::fs::create_dir_all(&accounts_dir).map_err(|_| "create ACME accounts directory failed".to_string())?;
        let account_name = if email.is_empty() { "default".to_string() } else { sanitize_name(email) };
        let account_path: PathBuf = accounts_dir.join(format!("{}.json", account_name));

        let (key, kid) = if account_path.exists() {
            let text =
                std::fs::read_to_string(&account_path).map_err(|_| "read ACME account file failed".to_string())?;
            let file: AccountFile =
                serde_json::from_str(&text).map_err(|_| "parse ACME account file failed".to_string())?;
            let der_bytes = base64::engine::general_purpose::STANDARD
                .decode(file.key_pkcs8_b64.as_bytes())
                .map_err(|_| "decode ACME account key failed".to_string())?;
            let key = SecretKey::from_pkcs8_der(&der_bytes).map_err(|_| "parse ACME account key failed".to_string())?;
            if file.directory_url == directory_url && !file.kid.is_empty() {
                let kid = validate_acme_url(&file.kid).map_err(|_| "stored ACME account kid is invalid".to_string())?;
                (key, kid)
            } else {
                (key, String::new())
            }
        } else {
            (SecretKey::random(&mut OsRng), String::new())
        };

        let thumbprint = Self::compute_thumbprint(&key);
        let mut account = Self {
            http,
            directory_url: directory_url.clone(),
            directory,
            key,
            kid,
            thumbprint,
            nonce: Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            test_skip_dns_propagation_wait: std::sync::atomic::AtomicBool::new(false),
        };

        if account.kid.is_empty() {
            let mut payload = json!({ "termsOfServiceAgreed": true });
            if !email.is_empty() {
                payload["contact"] = json!([format!("mailto:{}", email)]);
            }
            let resp = account.post(&account.directory.new_account.clone(), Some(&payload), true).await?;
            if resp.status != 200 && resp.status != 201 {
                return Err(format!("ACME newAccount failed (HTTP {})", resp.status));
            }
            let kid = resp
                .location
                .ok_or_else(|| "ACME newAccount returned no Location header".to_string())?;
            account.kid = validate_acme_url(&kid).map_err(|_| "ACME newAccount Location header rejected".to_string())?;
            let pkcs8 = account
                .key
                .to_pkcs8_der()
                .map_err(|_| "encode ACME account key failed".to_string())?;
            let file = AccountFile {
                key_pkcs8_b64: base64::engine::general_purpose::STANDARD.encode(pkcs8.as_bytes()),
                kid: account.kid.clone(),
                directory_url: directory_url.clone(),
                email: email.to_string(),
            };
            let text =
                serde_json::to_string_pretty(&file).map_err(|_| "serialize ACME account file failed".to_string())?;
            std::fs::write(&account_path, text).map_err(|_| "write ACME account file failed".to_string())?;
            // Never log kid/directory/email/account path/key material.
            tracing::info!("ACME account registered and stored locally");
        }
        Ok(account)
    }

    /// P1-16 local test hook: skip only the external Cloudflare DoH propagation wait on this
    /// account so a fully local TLS ACME mock can exercise `present -> notify -> poll -> cleanup`.
    /// Production default behaviour (external DoH wait up to the caller's timeout) is unchanged;
    /// this method exists only in unit-test or explicit non-default `test-utils` builds.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn disable_dns_propagation_wait_for_test(&self) {
        self.test_skip_dns_propagation_wait
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn wait_for_dns_propagation(&self, fqdn: &str, value: &str, timeout: Duration) {
        #[cfg(any(test, feature = "test-utils"))]
        if self.test_skip_dns_propagation_wait.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        wait_txt_propagation(fqdn, value, timeout).await;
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
            .map_err(|e| format!("ACME newNonce request failed ({})", transport_error_category(&e)))?;
        if resp.status().is_success() {
            if let Some(n) = resp
                .headers()
                .get("replay-nonce")
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
            {
                return Ok(n.to_string());
            }
        }
        // Some servers only answer GET on newNonce. Redirects are never followed; a non-2xx GET
        // is rejected with only its numeric status.
        let resp = self
            .http
            .get(&self.directory.new_nonce)
            .send()
            .await
            .map_err(|e| format!("ACME newNonce request failed ({})", transport_error_category(&e)))?;
        let status = resp.status().as_u16();
        if !is_success_status(status) {
            return Err(format!("ACME newNonce request failed (HTTP {})", status));
        }
        resp.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .ok_or_else(|| "ACME server returned no Replay-Nonce".to_string())
    }

    /// Signed POST request. `payload == None` means POST-as-GET. The request URL is validated
    /// before taking a nonce or signing. Any returned Location header is validated/canonicalized
    /// before exposure. Bodies of non-2xx responses are discarded unread and never surfaced.
    pub async fn post(&self, url: &str, payload: Option<&Value>, use_jwk: bool) -> Result<AcmeResponse, String> {
        let url = validate_acme_url(url)?;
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
        let signing_key =
            p256::ecdsa::SigningKey::from_slice(&self.key.to_bytes()).map_err(|_| "invalid ACME account key".to_string())?;
        let sig: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
        let body = json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64url(&sig.to_bytes()),
        });
        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/jose+json")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("ACME POST failed ({})", transport_error_category(&e)))?;
        let status = resp.status().as_u16();
        let raw_location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let location = match raw_location {
            Some(raw) => Some(validate_acme_url(&raw).map_err(|_| "ACME response Location header rejected".to_string())?),
            None => None,
        };
        if let Some(n) = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            *self.nonce.lock().unwrap() = Some(n.to_string());
        }
        let text = if is_success_status(status) {
            resp.text()
                .await
                .map_err(|e| format!("ACME response read failed ({})", transport_error_category(&e)))?
        } else {
            // Do not read or retain error/redirect bodies: they may be huge or malicious.
            String::new()
        };
        Ok(AcmeResponse { status, location, body: text })
    }

    pub async fn post_as_get(&self, url: &str) -> Result<AcmeResponse, String> {
        self.post(url, None, false).await
    }

    async fn post_expect_ok(&self, url: &str, payload: Option<&Value>) -> Result<AcmeResponse, String> {
        let resp = self.post(url, payload, false).await?;
        if !is_success_status(resp.status) {
            return Err(format!("ACME request failed (HTTP {})", resp.status));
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
        .map_err(|_| "HTTP-01 challenge listener could not bind".to_string())?;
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
        if !is_success_status(resp.status) {
            return Err(format!("ACME authorization poll failed (HTTP {})", resp.status));
        }
        let v = resp.json()?;
        match v.get("status").and_then(|s| s.as_str()).unwrap_or("") {
            "valid" => return Ok(()),
            "invalid" => return Err("ACME authorization failed (status invalid)".to_string()),
            "revoked" => return Err("ACME authorization failed (status revoked)".to_string()),
            "deactivated" => return Err("ACME authorization failed (status deactivated)".to_string()),
            "expired" => return Err("ACME authorization failed (status expired)".to_string()),
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for ACME authorization".to_string());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn wait_txt_propagation(fqdn: &str, value: &str, timeout: Duration) {
    let http = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    let start = Instant::now();
    let mut warned = false;
    loop {
        let ok = match http
            .get("https://cloudflare-dns.com/dns-query")
            .query(&[("name", fqdn), ("type", "TXT")])
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            Ok(resp) => {
                if is_success_status(resp.status().as_u16()) {
                    match resp.json::<Value>().await {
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
                    }
                } else {
                    false
                }
            }
            Err(_) => {
                if !warned {
                    tracing::warn!("DNS propagation check via DoH failed (transport error); will continue after timeout");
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
///
/// P1-16 ordering: the requested identifier, and for DNS-01 the final challenge FQDN shape, are
/// validated before newOrder. Server URLs and the server-returned authorization identifier are
/// validated before any hook/challenge state is constructed.
pub async fn obtain_certificate(account: &AcmeAccount, domain: &str, solver: ChallengeSolver<'_>) -> Result<ObtainedCertificate, String> {
    let requested = validate_identifier(domain)?;
    // RFC 8555 §7.1.3: a wildcard order authorizes the base domain (without "*.").
    let expected_authz = requested.strip_prefix("*.").unwrap_or(&requested).to_string();
    let precomputed_dns_fqdn = match &solver {
        ChallengeSolver::Dns01 { .. } => Some(build_dns01_fqdn(&expected_authz)?),
        ChallengeSolver::Http01 { .. } => None,
    };

    // 1. New order (uses only the validated canonical identifier)
    let new_order_url = account
        .directory
        .new_order
        .clone();
    let order_resp = account
        .post_expect_ok(
            &new_order_url,
            Some(&json!({ "identifiers": [{ "type": "dns", "value": requested }] })),
        )
        .await?;
    let order_url = order_resp
        .location
        .clone()
        .ok_or_else(|| "ACME newOrder returned no Location header".to_string())?;
    let order_url = validate_acme_url(&order_url).map_err(|_| "ACME order Location header rejected".to_string())?;
    let order = order_resp.json()?;

    // 2. Authorizations: validate every URL before any authorization request.
    let authz_values = order
        .get("authorizations")
        .and_then(|a| a.as_array())
        .ok_or_else(|| "ACME order has no authorizations".to_string())?;
    if authz_values.is_empty() {
        return Err("ACME order has no authorizations".to_string());
    }
    let mut authz_urls: Vec<String> = Vec::with_capacity(authz_values.len());
    for raw in authz_values {
        let raw = raw
            .as_str()
            .ok_or_else(|| "ACME order contained a malformed authorization URL".to_string())?;
        let canonical = validate_acme_url(raw).map_err(|_| "ACME order authorization URL rejected".to_string())?;
        authz_urls.push(canonical);
    }

    for authz_url in &authz_urls {
        let resp = account.post_as_get(authz_url).await?;
        if !is_success_status(resp.status) {
            return Err(format!("ACME authorization request failed (HTTP {})", resp.status));
        }
        let authz = resp.json()?;
        // Validate the server-returned identifier before status short-circuits, before any
        // FQDN/challenge construction and before any hook. Missing or non-"dns" type is invalid.
        let ident = authz
            .get("identifier")
            .and_then(|i| i.as_object())
            .ok_or_else(|| "ACME authorization is missing its identifier".to_string())?;
        let ident_type = ident
            .get("type")
            .and_then(|t| t.as_str())
            .ok_or_else(|| "ACME authorization identifier type is missing".to_string())?;
        if ident_type != "dns" {
            return Err("ACME authorization identifier type is not dns".to_string());
        }
        let raw_ident = ident
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "ACME authorization identifier value is missing".to_string())?;
        let authz_identifier = match_authorization_identifier(raw_ident, &expected_authz)?;
        let status = authz.get("status").and_then(|s| s.as_str()).unwrap_or("");
        if status == "valid" {
            continue;
        }
        let challenges = authz
            .get("challenges")
            .and_then(|c| c.as_array())
            .ok_or_else(|| "ACME authorization has no challenges".to_string())?;
        let wanted = match &solver {
            ChallengeSolver::Http01 { .. } => "http-01",
            ChallengeSolver::Dns01 { .. } => "dns-01",
        };
        let challenge = challenges
            .iter()
            .find(|c| c.get("type").and_then(|t| t.as_str()) == Some(wanted))
            .ok_or_else(|| format!("ACME server offered no {} challenge for the validated identifier", wanted))?;
        let token = challenge
            .get("token")
            .and_then(|t| t.as_str())
            .ok_or_else(|| "ACME challenge token is missing or invalid".to_string())?;
        validate_challenge_token(token).map_err(|e| format!("ACME {} challenge rejected: {}", wanted, e))?;
        let raw_challenge_url = challenge
            .get("url")
            .and_then(|u| u.as_str())
            .ok_or_else(|| "ACME challenge URL is missing or invalid".to_string())?;
        let challenge_url =
            validate_acme_url(raw_challenge_url).map_err(|_| "ACME challenge URL rejected".to_string())?;
        let key_auth = format!("{}.{}", token, account.thumbprint());

        match &solver {
            ChallengeSolver::Http01 { bind } => {
                let (stop_tx, stop_rx) = watch::channel(false);
                run_http01_server(bind.clone(), token.to_string(), key_auth.clone(), stop_rx).await?;
                let notify = account.post_expect_ok(&challenge_url, Some(&json!({}))).await;
                let poll = match notify {
                    Ok(_) => poll_authorization(account, authz_url, Duration::from_secs(90)).await,
                    Err(e) => Err(e),
                };
                let _ = stop_tx.send(true);
                poll?;
                tracing::info!("HTTP-01 challenge valid for {}", authz_identifier);
            }
            ChallengeSolver::Dns01 { cfg } => {
                let digest = b64url(&Sha256::digest(key_auth.as_bytes()));
                let fqdn = match &precomputed_dns_fqdn {
                    Some(f) => f.clone(),
                    None => build_dns01_fqdn(&authz_identifier)?,
                };
                let cleanup_token = dns::present(cfg, &fqdn, &digest).await?;
                account.wait_for_dns_propagation(&fqdn, &digest, Duration::from_secs(90)).await;
                let notify = account.post_expect_ok(&challenge_url, Some(&json!({}))).await;
                let poll = match notify {
                    Ok(_) => poll_authorization(account, authz_url, Duration::from_secs(120)).await,
                    Err(e) => Err(e),
                };
                // Cleanup runs on notify/poll failure just like on success.
                if let Err(e) = dns::cleanup(cfg, &fqdn, &digest, cleanup_token.as_deref()).await {
                    tracing::warn!("DNS-01 cleanup for {} failed: {}", fqdn, e);
                }
                poll?;
                tracing::info!("DNS-01 challenge valid for {}", authz_identifier);
            }
        }
    }

    // 3. Finalize with a fresh P-256 key + CSR for the original validated canonical identifier.
    let cert_key = SecretKey::random(&mut OsRng);
    let csr_der = der::build_csr_der(&cert_key, &requested)?;
    let raw_finalize_url = order
        .get("finalize")
        .and_then(|f| f.as_str())
        .ok_or_else(|| "ACME order has no finalize URL".to_string())?;
    let finalize_url = validate_acme_url(raw_finalize_url).map_err(|_| "ACME order finalize URL rejected".to_string())?;
    let fin = account
        .post_expect_ok(&finalize_url, Some(&json!({ "csr": b64url(&csr_der) })))
        .await?;
    let _ = fin;

    // 4. Poll order until valid
    let deadline = Instant::now() + Duration::from_secs(90);
    let cert_url = loop {
        let resp = account.post_as_get(&order_url).await?;
        if !is_success_status(resp.status) {
            return Err(format!("ACME order poll failed (HTTP {})", resp.status));
        }
        let v = resp.json()?;
        match v.get("status").and_then(|s| s.as_str()).unwrap_or("") {
            "valid" => {
                let raw = v
                    .get("certificate")
                    .and_then(|c| c.as_str())
                    .ok_or_else(|| "ACME order became valid without a certificate URL".to_string())?;
                break validate_acme_url(raw).map_err(|_| "ACME certificate URL rejected".to_string())?;
            }
            "invalid" => return Err("ACME order became invalid".to_string()),
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for ACME order to become valid".into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };

    // 5. Download certificate chain. Error bodies are never read/echoed; success is preserved.
    let cert_resp = account.post_as_get(&cert_url).await?;
    if !is_success_status(cert_resp.status) {
        return Err(format!("ACME certificate download failed (HTTP {})", cert_resp.status));
    }
    let cert_pem = cert_resp.body;
    let pkcs8 = cert_key
        .to_pkcs8_der()
        .map_err(|_| "encode certificate key failed".to_string())?;
    let key_pem = pem_encode("PRIVATE KEY", pkcs8.as_bytes());
    Ok(ObtainedCertificate { cert_pem, key_pem })
}

/// Encode a PKCS#8 DER private key as PEM (exposed for tests/tools).
pub fn encode_private_key_pem(secret: &SecretKey) -> Result<String, String> {
    let doc = secret
        .to_pkcs8_der()
        .map_err(|_| "encode private key failed".to_string())?;
    Ok(pem_encode("PRIVATE KEY", doc.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::dns::test_support::{helper as hook_helper, lock_clean_hook_env, read_invocations, unique_dir};
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    // TEST-ONLY localhost fixture generated by the P1-16 artifact script. native-tls 0.2.12
    // cannot import an ephemeral PKCS#12 identity under this harness account, so the mock's
    // TLS termination is a small Python-stdlib localhost proxy in front of a plain Rust HTTP
    // mock. The production client under test is still the real hardened reqwest/native-tls
    // builder with an injected trusted test root.
    const TEST_ROOT_PEM: &[u8] = include_bytes!("../../tests/fixtures/p116_tls/root.pem");
    const TEST_TLS_PROXY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/p116_tls/tls_proxy.py");
    const TEST_SERVER_CRT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/p116_tls/server.crt");
    const TEST_SERVER_KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/p116_tls/server.key");
    const SYNTHETIC_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nP116-LOCAL-MOCK-SYNTHETIC-CERT\n-----END CERTIFICATE-----\n";
    // Canonical unpadded base64url of bytes 0x00..=0x17 (24 bytes, 192 bits).
    const GOOD_TOKEN: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX";

    // -----------------------------------------------------------------------
    // Pure validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn identifier_validation_accepts_canonical_lowercase_and_valid_wildcards() {
        for valid in [
            "example.com",
            "sub.example.com",
            "a-b.example.com",
            "xn--bcher-kva.example",
            "123.example",
            "*.example.com",
            "*.sub.example.co.uk",
            "a.b.c.d.example",
        ] {
            assert_eq!(validate_identifier(valid).unwrap(), valid, "valid identifier {valid:?}");
        }
        let label63 = "a".repeat(63);
        assert!(validate_identifier(&format!("{label63}.example.com")).is_ok());
        let name253 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(61));
        assert_eq!(name253.len(), 253);
        assert_eq!(validate_identifier(&name253).unwrap(), name253);
    }

    #[test]
    fn identifier_validation_rejects_bypass_variants_without_echo() {
        let label63 = "a".repeat(63);
        let label64 = "a".repeat(64);
        let name254 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(62));
        assert_eq!(name254.len(), 254);
        let invalid: Vec<String> = vec![
            String::new(),
            "localhost".into(),
            "Example.com".into(),
            "example.COM".into(),
            "EXAMPLE.COM".into(),
            "*.Example.com".into(),
            "XN--BCHER-KVA.example".into(),
            "example.com.".into(),
            "*.example.com.".into(),
            ".example.com".into(),
            "example..com".into(),
            " example.com".into(),
            "example.com ".into(),
            "exa mple.com".into(),
            "example.com\t".into(),
            "example.com\n".into(),
            "example.com\r".into(),
            "exam\tple.com".into(),
            "example.com\0".into(),
            "example.com\x1f".into(),
            "example.com\x7f".into(),
            "example.com/path".into(),
            "example.com\\path".into(),
            "example.com%2f.evil".into(),
            "example.com%00".into(),
            "example.com:443".into(),
            "example.com;echo".into(),
            "example.com&echo".into(),
            "example.com`id`".into(),
            "example.com$(id)".into(),
            "example.com+plus".into(),
            "example.com=eq".into(),
            "foo_bar.example.com".into(),
            "_acme-challenge.example.com".into(),
            "bücher.example".into(),
            "例子.测试".into(),
            "example.com\u{200b}".into(),
            "*.example.com\u{ff0e}".into(),
            "*".into(),
            "*.".into(),
            "*.com".into(),
            "*.*.example.com".into(),
            "www.*.example.com".into(),
            "foo*.example.com".into(),
            "*example.com".into(),
            "**.example.com".into(),
            "*.example..com".into(),
            "-example.com".into(),
            "example-.com".into(),
            "sub.-bad.example.com".into(),
            "sub.bad-.example.com".into(),
            format!("{label64}.example.com"),
            format!("*.{label64}.example.com"),
            name254,
            format!("{}..example.com", "a".repeat(240)),
        ];
        for bad in &invalid {
            let err = validate_identifier(bad).expect_err(&format!("must reject identifier {bad:?}"));
            assert!(
                err.starts_with("invalid ACME identifier:"),
                "error must be a fixed safe category, got {err:?}"
            );
            if bad.len() > 3 {
                assert!(!err.contains(bad.as_str()), "error must not echo the rejected identifier: {err:?}");
            }
        }
        let canary = "P116_IDENTIFIER_CANARY_7e4c";
        for bad in [
            format!("{canary}.Example.com"),
            format!("{canary}.example.com."),
            format!("{canary}.example.com%2f"),
            format!("{canary}_bad.example.com"),
            format!("{canary}/example.com"),
            format!("{canary}\nexample.com"),
            format!("*.*.{canary}.example.com"),
        ] {
            let err = validate_identifier(&bad).unwrap_err();
            assert!(!err.contains(canary), "identifier canary leaked in error: {err}");
        }
    }

    #[test]
    fn dns01_fqdn_validation_and_length_bounds() {
        for valid in [
            "_acme-challenge.example.com",
            "_acme-challenge.sub.example.com",
            "_acme-challenge.a-b.example.com",
            "_acme-challenge.xn--bcher-kva.example",
        ] {
            assert_eq!(validate_dns01_fqdn(valid).unwrap(), valid);
            let base = valid.strip_prefix("_acme-challenge.").unwrap();
            assert_eq!(build_dns01_fqdn(base).unwrap(), valid);
        }
        let label63 = "a".repeat(63);
        let base237 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(45));
        assert_eq!(base237.len(), 237);
        let fqdn253 = build_dns01_fqdn(&base237).unwrap();
        assert_eq!(fqdn253.len(), 253);
        assert!(validate_dns01_fqdn(&fqdn253).is_ok());
        // A 238-char base is a valid identifier but its DNS-01 FQDN would be 254 chars.
        let base238 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(46));
        assert_eq!(base238.len(), 238);
        assert!(validate_identifier(&base238).is_ok());
        let err = build_dns01_fqdn(&base238).unwrap_err();
        assert!(err.contains("253"), "length rejection should be explicit: {err}");
        assert!(validate_dns01_fqdn(&format!("_acme-challenge.{base238}")).is_err());

        for bad in [
            "",
            "example.com",
            "_acme-challenge",
            "_acme-challenge.",
            "_acme-challenge.EXAMPLE.com",
            "_ACME-CHALLENGE.example.com",
            "_acme-challenge.Example.com",
            "_acme-challenge.example.com.",
            "_acme-challenge..example.com",
            "_acme-challenge.-bad.example.com",
            "_acme-challenge.bad-.example.com",
            "_acme-challenge.example",
            "_acme-challenge.localhost",
            "_acme-challenge._srv.example.com",
            "_acme-challenge.foo_bar.example.com",
            "_acme-challenge.*.example.com",
            "_acme-challeng.example.com",
            "acme-challenge.example.com",
            "__acme-challenge.example.com",
            "_acme-challenge.example.com ",
            " _acme-challenge.example.com",
            "_acme-challenge.exa mple.com",
            "_acme-challenge.example.com\t",
            "_acme-challenge.example.com\n",
            "_acme-challenge.example.com\0",
            "_acme-challenge.example.com/path",
            "_acme-challenge.example.com\\path",
            "_acme-challenge.example.com%2f",
            "_acme-challenge.example.com:443",
            "_acme-challenge.example.com&echo",
            "_acme-challenge.example.com;echo",
            "_acme-challenge.example.com`id`",
            "_acme-challenge.example.com$(id)",
            "_acme-challenge.bücher.example",
            "_acme-challenge.例子.测试",
        ] {
            let err = validate_dns01_fqdn(bad).expect_err(&format!("must reject DNS-01 FQDN {bad:?}"));
            assert!(err.starts_with("invalid DNS-01 FQDN:"), "fixed safe category: {err}");
        }
        // build_dns01_fqdn accepts only a canonical authorization base name, never a wildcard.
        for bad in ["*.example.com", "Example.com", "example.com.", "_acme-challenge.example.com", "localhost", ""] {
            assert!(build_dns01_fqdn(bad).is_err(), "must reject authz base {bad:?}");
        }
        assert!(validate_dns01_fqdn(&format!("_acme-challenge.{label63}")).is_err());
    }

    #[test]
    fn authorization_identifier_must_exactly_match_expected_canonical_name() {
        assert_eq!(match_authorization_identifier("example.com", "example.com").unwrap(), "example.com");
        assert_eq!(
            match_authorization_identifier("sub.example.com", "sub.example.com").unwrap(),
            "sub.example.com"
        );
        for (raw, expected) in [
            ("evil.example.com", "example.com"),
            ("sub.example.com", "example.com"),
            ("example.com", "sub.example.com"),
            ("example.com.evil.test", "example.com"),
            ("example.com.", "example.com"),
            ("EXAMPLE.COM", "example.com"),
            (" example.com", "example.com"),
            ("example.com ", "example.com"),
            ("example.com/evil", "example.com"),
            ("example.com%2e", "example.com"),
            ("*.example.com", "example.com"),
            ("example.com", "*.example.com"),
            ("", "example.com"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("xn--bcher-kva.example.", "xn--bcher-kva.example"),
        ] {
            let err = match_authorization_identifier(raw, expected)
                .expect_err(&format!("must reject authz identifier {raw:?} for expected {expected:?}"));
            assert!(!err.contains(raw) || raw.is_empty(), "authz mismatch error must not echo raw value: {err}");
        }
        // RFC 8555 §7.1.3: wildcard authorization object carries the base name without "*.".
        assert_eq!(match_authorization_identifier("example.com", "example.com").unwrap(), "example.com");
    }

    #[test]
    fn challenge_token_validation_is_strict_base64url_with_128_bit_minimum() {
        let token16 = b64url(&[0x5au8; 16]);
        assert_eq!(token16.len(), 22);
        let token32 = b64url(&[0xa5u8; 32]);
        assert!(validate_challenge_token(&token32).is_ok());
        let token48 = b64url(&(0u8..48).collect::<Vec<u8>>());
        for valid in [token16.as_str(), GOOD_TOKEN, token32.as_str(), token48.as_str()] {
            assert!(validate_challenge_token(valid).is_ok(), "valid token {valid:?}");
        }
        for bad in [
            "",
            "A",
            "AAAA",
            "AAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            "AAAAAAAAAAAAAAAAAAAAAA=",
            "AAAAAAAAAAAAAAAAAAAAA+",
            "AAAAAAAAAAAAAAAAAAAAA/",
            "AAAAAAAAAAAAAAAAAAAAA.",
            "AAAAAAAAAAAAAAAAAAAAA ",
            " AAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAA\n",
            "AAAAAAAAAAAAAAAAAAAAA;echo",
            "AAAAAAAAAAAAAAAAAAAAA&echo",
            "AAAAAAAAAAAAAAAAAAAAA$(id)",
            "AAAAAAAAAAAAAAAAAAAAA`id`",
            "AAAAAAAAAAAAAAAAAAAAA%PATH%",
            "AAAAAAAAAAAAAAAAAAAAA\"",
            "AAAAAAAAAAAAAAAAAAAAA'",
            "AAAAAAAAAAAAAAAAAAAAA\\",
            "AAAAAAAAAAAAAAAAAAAAA/../../etc/passwd",
            "AAAAAAAAAAAAAAAAAAAAA%2f",
            "AAAAAAAAAAAAAAAAAAAAA\u{00e9}",
            "AAAAAAAAAAAAAAAAAAAAA\u{200b}",
        ] {
            let err = validate_challenge_token(bad).expect_err(&format!("must reject challenge token {bad:?}"));
            assert!(err.starts_with("invalid ACME challenge token:"), "safe category: {err}");
            if bad.len() >= 8 {
                assert!(!err.contains(bad), "token error must not echo the token: {err}");
            }
        }
        // A canonical 20-char base64url token decodes to only 15 bytes (below 128 bits).
        let token15 = b64url(&[0x11u8; 15]);
        assert_eq!(token15.len(), 20);
        assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(token15.as_bytes()).unwrap().len(), 15);
        assert!(validate_challenge_token(&token15).is_err());
        let canary = "P116_TOKEN_CANARY_9b2e";
        let err = validate_challenge_token(&format!("{canary}$(id)")).unwrap_err();
        assert!(!err.contains(canary));
    }

    #[test]
    fn acme_url_validation_is_strict_https_and_returns_canonical_url() {
        for (raw, canonical) in [
            (LE_PRODUCTION, LE_PRODUCTION),
            ("HTTPS://Example.COM:443/directory", "https://example.com/directory"),
            ("HtTpS://example.com:8443/a/b?x=1&y=2", "https://example.com:8443/a/b?x=1&y=2"),
            ("https://localhost:14000/dir", "https://localhost:14000/dir"),
            ("https://127.0.0.1:14000/dir", "https://127.0.0.1:14000/dir"),
            ("https://[::1]:8443/dir", "https://[::1]:8443/dir"),
            ("https://acme.example.test/directory", "https://acme.example.test/directory"),
        ] {
            assert_eq!(validate_acme_url(raw).unwrap(), canonical, "valid URL {raw:?}");
        }
        let invalid = [
            "",
            "http://acme.example.test/directory",
            "HTTP://acme.example.test/directory",
            "Http://acme.example.test/directory",
            "HtTp://acme.example.test/directory",
            "ftp://acme.example.test/directory",
            "file:///etc/passwd",
            "ws://acme.example.test/directory",
            "wss://acme.example.test/directory",
            "https:/acme.example.test/directory",
            "https:acme.example.test/directory",
            "https:///directory",
            "https://",
            "https:////acme.example.test/directory",
            "https:\\\\acme.example.test\\directory",
            "https://acme.example.test\\directory",
            " https://acme.example.test/directory",
            "https://acme.example.test/directory ",
            "\thttps://acme.example.test/directory",
            "https://acme.example.test/dir\nectory",
            "https://acme.example.test/dir\rectory",
            "https://acme.example.test/dir\0ectory",
            "https://acme.example.test/a b",
            "https://acme.example.test/a\tb",
            "https://acme.example.test/#fragment",
            "https://acme.example.test/#",
            "https://acme.example.test/dir?x=1#frag",
            "https://user:pass@acme.example.test/directory",
            "https://user@acme.example.test/directory",
            "https://@acme.example.test/directory",
            "https://:@acme.example.test/directory",
            "https://user%40acme.example.test/directory",
            "https://exämple.test/directory",
            "https://acme.example.test/\u{200b}",
            "https://acme.example.test:bad/directory",
            "https://:443/directory",
            "https://?query-only",
            "//acme.example.test/directory",
            "acme.example.test/directory",
        ];
        for bad in invalid {
            let err = validate_acme_url(bad).expect_err(&format!("must reject URL {bad:?}"));
            assert!(err.starts_with("ACME URL rejected:"), "safe category for {bad:?}: {err}");
            if bad.len() > 4 {
                assert!(!err.contains(bad), "URL error must not echo raw URL: {err}");
            }
        }
        let canary = "P116_URL_CANARY_31f9";
        for bad in [
            format!("http://user:{canary}@127.0.0.1:1/dir?token={canary}#{canary}"),
            format!("https://user:{canary}@127.0.0.1:1/dir?token={canary}"),
            format!("https://127.0.0.1:1/dir?token={canary}#{canary}"),
            format!("https://127.0.0.1:1/dir?token={canary}\n"),
            format!("https://127.0.0.1:1\\{}?token={canary}", canary),
            format!("https:\\\\127.0.0.1\\{canary}"),
            format!("ftp://127.0.0.1/{canary}"),
        ] {
            let err = validate_acme_url(&bad).unwrap_err();
            assert!(!err.contains(canary), "URL canary leaked in validation error: {err}");
        }
        // Query strings are allowed and preserved on an otherwise clean HTTPS URL.
        let with_query = "https://acme.example.test/dir?x=1&y=two";
        assert_eq!(validate_acme_url(with_query).unwrap(), with_query);
    }

    #[test]
    fn account_file_debug_and_response_json_errors_are_redacted() {
        let file = AccountFile {
            key_pkcs8_b64: "P116_KEY_PKCS8_CANARY_4a9c".into(),
            kid: "https://acme.example.test/acct/P116_KID_CANARY?token=P116_QUERY_CANARY".into(),
            directory_url: "https://acme.example.test/dir?P116_DIR_CANARY".into(),
            email: "P116_EMAIL_CANARY@example.invalid".into(),
        };
        let debug = format!("{:?}", file);
        assert!(debug.contains("AccountFile"));
        assert!(debug.contains("<redacted>"));
        for canary in [
            "P116_KEY_PKCS8_CANARY_4a9c",
            "P116_KID_CANARY",
            "P116_QUERY_CANARY",
            "P116_DIR_CANARY",
            "P116_EMAIL_CANARY",
        ] {
            assert!(!debug.contains(canary), "AccountFile Debug leaked {canary}: {debug}");
        }
        for body in [
            "{\"injected\":\"P116_BODY_CANARY_7c1f0d9a\"",
            "P116_BODY_CANARY_7c1f0d9a not json",
            "{\"error\":{\"detail\":\"P116_BODY_CANARY_7c1f0d9a\",\"value\":12345}} trailing",
            "",
        ] {
            let resp = AcmeResponse {
                status: 400,
                location: None,
                body: body.to_string(),
            };
            let err = resp.json().unwrap_err();
            assert_eq!(err, "invalid ACME JSON response");
            assert!(!err.contains("P116_BODY_CANARY"));
        }
        let good = AcmeResponse {
            status: 200,
            location: None,
            body: "{\"status\":\"valid\"}".into(),
        };
        assert_eq!(good.json().unwrap()["status"], "valid");
    }

    // -----------------------------------------------------------------------
    // Local count-based plain HTTP server (must never be contacted after P1-16)
    // -----------------------------------------------------------------------

    struct PlainCounter {
        port: u16,
        hits: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl PlainCounter {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let hits_thread = hits.clone();
            let stop_thread = stop.clone();
            let join = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            hits_thread.fetch_add(1, Ordering::SeqCst);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let mut buf = [0u8; 2048];
                            let _ = stream.read(&mut buf);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                            );
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                hits,
                stop,
                join: Some(join),
            }
        }
        fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{}", self.port, path)
        }
        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    impl Drop for PlainCounter {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    // -----------------------------------------------------------------------
    // Local TLS ACME mock (trusted-root client built on the production builder)
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    struct MockReply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockReply {
        fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.into(),
            }
        }
        fn json(status: u16, value: Value) -> Self {
            Self::new(status, serde_json::to_vec(&value).unwrap()).header("Content-Type", "application/json")
        }
        fn header(mut self, name: &str, value: impl Into<String>) -> Self {
            self.headers.push((name.to_string(), value.into()));
            self
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        path: String,
        body: Vec<u8>,
    }

    #[derive(Clone, Debug)]
    enum Scenario {
        Good,
        AuthzIdentifier(String),
        AuthzIdentifierType(String),
        AuthzIdentifierMissing,
        AuthzStatusInvalid,
        Token(String),
        ChallengeUrl(String),
        OrderAuthzUrl(String),
        FinalizeUrl(String),
        CertUrl(String),
        DirectoryRaw(u16, String),
        DirectoryRedirect(String),
        DirectoryNewNonce(String),
        DirectoryNewAccount(String),
        DirectoryNewOrder(String),
        NewAccountError(u16, String),
        NewAccountLocation(String),
        NewOrderError(u16, String),
        NewOrderRedirect(String),
        AuthzHttpError(u16, String),
        ChallengeNotifyError(u16, String),
        FinalizeError(u16, String),
        OrderPollError(u16, String),
        OrderInvalid(String),
        CertDownloadError(u16, String),
    }

    struct TlsMockServer {
        port: u16,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
        proxy: Option<Child>,
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    fn read_request<R: Read + Write>(stream: &mut R) -> Option<RecordedRequest> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let first = lines.next()?;
        let mut first_parts = first.split_whitespace();
        let method = first_parts.next()?.to_string();
        let target = first_parts.next()?.to_string();
        let path = target.split('?').next().unwrap_or("/").to_string();
        let lower = head.to_ascii_lowercase();
        let content_length = lines
            .clone()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        if lower.contains("expect: 100-continue") {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_length {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => body.extend_from_slice(&tmp[..n]),
            }
        }
        body.truncate(content_length);
        Some(RecordedRequest { method, path, body })
    }

    impl TlsMockServer {
        fn start(scenario: Scenario, requested_domain: &str) -> Self {
            // Plain Rust HTTP mock first; the Python-stdlib localhost TLS proxy terminates
            // HTTPS on an ephemeral port and relays decrypted bytes to this listener.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let plain_port = listener.local_addr().unwrap().port();
            let mut proxy = Command::new("python")
                .arg(TEST_TLS_PROXY)
                .arg(TEST_SERVER_CRT)
                .arg(TEST_SERVER_KEY)
                .arg(plain_port.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("python must be runnable from PATH for the P1-16 localhost TLS test mock");
            let mut port_line = String::new();
            {
                let stdout = proxy.stdout.take().expect("TLS proxy stdout pipe");
                let mut reader = BufReader::new(stdout);
                reader.read_line(&mut port_line).expect("TLS proxy must report its listening port");
            }
            let port: u16 = port_line
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("invalid TLS proxy port line: {port_line:?}"));
            let base = format!("https://127.0.0.1:{}", port);
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let requests_thread = requests.clone();
            let stop_thread = stop.clone();
            let scenario_thread = scenario.clone();
            let requested_domain = requested_domain.to_string();
            let default_authz = requested_domain
                .strip_prefix("*.")
                .unwrap_or(requested_domain.as_str())
                .to_string();
            let join = std::thread::spawn(move || {
                let mut authz_reads: usize = 0;
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                            let mut tls = stream;
                            let Some(req) = read_request(&mut tls) else {
                                continue;
                            };
                            requests_thread.lock().unwrap().push(req.clone());
                            let url = |path: &str| format!("{}{}", base, path);
                            let nonce = "p116-local-test-nonce";
                            let reply = match (req.method.as_str(), req.path.as_str()) {
                                ("GET", "/directory") => match &scenario_thread {
                                    Scenario::DirectoryRaw(status, body) => MockReply::new(*status, body.clone()),
                                    Scenario::DirectoryRedirect(location) => {
                                        MockReply::new(302, "P116_REDIRECT_BODY_CANARY").header("Location", location.clone())
                                    }
                                    _ => {
                                        let mut nonce_url = url("/nonce");
                                        let mut account_url = url("/new-account");
                                        let mut order_url = url("/new-order");
                                        match &scenario_thread {
                                            Scenario::DirectoryNewNonce(v) => nonce_url = v.clone(),
                                            Scenario::DirectoryNewAccount(v) => account_url = v.clone(),
                                            Scenario::DirectoryNewOrder(v) => order_url = v.clone(),
                                            _ => {}
                                        }
                                        MockReply::json(
                                            200,
                                            json!({
                                                "newNonce": nonce_url,
                                                "newAccount": account_url,
                                                "newOrder": order_url,
                                                "meta": {"termsOfService": url("/tos")}
                                            }),
                                        )
                                    }
                                },
                                ("HEAD", "/nonce") => MockReply::new(200, Vec::new()).header("Replay-Nonce", nonce),
                                ("GET", "/nonce") => MockReply::new(200, Vec::new()).header("Replay-Nonce", nonce),
                                ("POST", "/new-account") => match &scenario_thread {
                                    Scenario::NewAccountError(status, body) => {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    }
                                    Scenario::NewAccountLocation(location) => MockReply::new(201, "{}")
                                        .header("Location", location.clone())
                                        .header("Replay-Nonce", nonce),
                                    _ => MockReply::new(201, "{}")
                                        .header("Location", url("/acct/1"))
                                        .header("Replay-Nonce", nonce),
                                },
                                ("POST", "/new-order") => match &scenario_thread {
                                    Scenario::NewOrderError(status, body) => {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    }
                                    Scenario::NewOrderRedirect(location) => MockReply::new(307, "P116_REDIRECT_BODY_CANARY")
                                        .header("Location", location.clone())
                                        .header("Replay-Nonce", nonce),
                                    _ => {
                                        let authz = match &scenario_thread {
                                            Scenario::OrderAuthzUrl(raw) => raw.clone(),
                                            _ => url("/authz/1"),
                                        };
                                        let finalize = match &scenario_thread {
                                            Scenario::FinalizeUrl(raw) => raw.clone(),
                                            _ => url("/finalize/1"),
                                        };
                                        MockReply::json(
                                            201,
                                            json!({
                                                "status": "pending",
                                                "identifiers": [{"type": "dns", "value": &requested_domain}],
                                                "authorizations": [authz],
                                                "finalize": finalize
                                            }),
                                        )
                                        .header("Location", url("/order/1"))
                                        .header("Replay-Nonce", nonce)
                                    }
                                },
                                ("POST", "/authz/1") => {
                                    if let Scenario::AuthzHttpError(status, body) = &scenario_thread {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    } else {
                                        authz_reads += 1;
                                        let obj = if authz_reads == 1 {
                                            let ident = match &scenario_thread {
                                                Scenario::AuthzIdentifierMissing => Value::Null,
                                                Scenario::AuthzIdentifier(raw) => {
                                                    json!({"type": "dns", "value": raw})
                                                }
                                                Scenario::AuthzIdentifierType(kind) => {
                                                    json!({"type": kind, "value": default_authz})
                                                }
                                                _ => json!({"type": "dns", "value": default_authz}),
                                            };
                                            let token = match &scenario_thread {
                                                Scenario::Token(t) => t.clone(),
                                                _ => GOOD_TOKEN.to_string(),
                                            };
                                            let chall_url = match &scenario_thread {
                                                Scenario::ChallengeUrl(raw) => raw.clone(),
                                                _ => url("/chall/1"),
                                            };
                                            let mut o = json!({
                                                "status": "pending",
                                                "challenges": [
                                                    {"type": "http-01", "url": url("/http-chall/1"), "token": "ignored-http-token"},
                                                    {"type": "dns-01", "url": chall_url, "token": token}
                                                ]
                                            });
                                            if !ident.is_null() {
                                                o["identifier"] = ident;
                                            }
                                            o
                                        } else if matches!(scenario_thread, Scenario::AuthzStatusInvalid) {
                                            json!({
                                                "status": "invalid",
                                                "identifier": {"type": "dns", "value": default_authz},
                                                "error": {"type": "urn:ietf:params:acme:error:unauthorized", "detail": "P116_AUTHZ_ERROR_VALUE_CANARY"}
                                            })
                                        } else {
                                            json!({
                                                "status": "valid",
                                                "identifier": {"type": "dns", "value": default_authz}
                                            })
                                        };
                                        MockReply::json(200, obj).header("Replay-Nonce", nonce)
                                    }
                                }
                                ("POST", "/chall/1") => match &scenario_thread {
                                    Scenario::ChallengeNotifyError(status, body) => {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    }
                                    _ => MockReply::json(200, json!({})).header("Replay-Nonce", nonce),
                                },
                                ("POST", "/finalize/1") => match &scenario_thread {
                                    Scenario::FinalizeError(status, body) => {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    }
                                    _ => MockReply::json(200, json!({"status": "processing"}))
                                        .header("Location", url("/order/1"))
                                        .header("Replay-Nonce", nonce),
                                },
                                ("POST", "/order/1") => match &scenario_thread {
                                    Scenario::OrderPollError(status, body) => {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    }
                                    Scenario::OrderInvalid(body) => MockReply::json(
                                        200,
                                        json!({"status": "invalid", "error": {"detail": body}}),
                                    )
                                    .header("Replay-Nonce", nonce),
                                    _ => {
                                        let cert = match &scenario_thread {
                                            Scenario::CertUrl(raw) => raw.clone(),
                                            _ => url("/cert/1"),
                                        };
                                        MockReply::json(200, json!({"status": "valid", "certificate": cert}))
                                            .header("Replay-Nonce", nonce)
                                    }
                                },
                                ("POST", "/cert/1") => match &scenario_thread {
                                    Scenario::CertDownloadError(status, body) => {
                                        MockReply::new(*status, body.clone()).header("Replay-Nonce", nonce)
                                    }
                                    _ => MockReply::new(
                                        200,
                                        SYNTHETIC_CERT_PEM.as_bytes().to_vec(),
                                    )
                                    .header("Content-Type", "application/pem-certificate-chain")
                                    .header("Replay-Nonce", nonce),
                                },
                                _ => MockReply::json(404, json!({"error": "P116_UNEXPECTED_PATH_CANARY"})),
                            };
                            let mut head = format!("HTTP/1.1 {}\r\n", reply.status);
                            for (k, v) in &reply.headers {
                                head.push_str(&format!("{}: {}\r\n", k, v));
                            }
                            head.push_str(&format!(
                                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                                reply.body.len()
                            ));
                            let _ = tls.write_all(head.as_bytes());
                            let _ = tls.write_all(&reply.body);
                            let _ = tls.flush();
                            let _ = tls.shutdown(std::net::Shutdown::Both);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                requests,
                stop,
                join: Some(join),
                proxy: Some(proxy),
            }
        }

        fn url(&self, path: &str) -> String {
            format!("https://127.0.0.1:{}{}", self.port, path)
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.requests.lock().unwrap().clone()
        }

        fn paths(&self) -> Vec<String> {
            self.requests().into_iter().map(|r| format!("{} {}", r.method, r.path)).collect()
        }
    }

    impl Drop for TlsMockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(mut child) = self.proxy.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    fn hook_cfg(record: &Path, exit_spec: &str, noise: &str) -> CertConfig {
        let mut cfg = CertConfig::default();
        cfg.provider = "exec".into();
        cfg.dns_hook_argv = vec![
            hook_helper().display().to_string(),
            "--p116-record".into(),
            record.display().to_string(),
            exit_spec.into(),
            noise.into(),
        ];
        cfg
    }

    async fn load_account(server: &TlsMockServer, storage: &Path) -> Result<AcmeAccount, String> {
        AcmeAccount::load_or_create_with_trusted_root_for_test(
            storage,
            "p116-test@example.invalid",
            &server.url("/directory"),
            TEST_ROOT_PEM,
        )
        .await
    }

    struct FlowOutcome {
        result: Result<ObtainedCertificate, String>,
        record: PathBuf,
        server: TlsMockServer,
        storage: PathBuf,
    }

    async fn run_dns_flow(scenario: Scenario, domain: &str, exit_spec: &str, noise: &str) -> FlowOutcome {
        let dir = unique_dir("acme-flow");
        let record = dir.join("hook-record.hex");
        let cfg = hook_cfg(&record, exit_spec, noise);
        let server = TlsMockServer::start(scenario, domain);
        let storage = dir.join("storage");
        let account = load_account(&server, &storage)
            .await
            .expect("local TLS mock must complete account registration");
        account.disable_dns_propagation_wait_for_test();
        let result = obtain_certificate(&account, domain, ChallengeSolver::Dns01 { cfg: &cfg }).await;
        FlowOutcome {
            result,
            record,
            server,
            storage,
        }
    }

    // -----------------------------------------------------------------------
    // Local TLS end-to-end tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn local_tls_mock_full_dns01_issuance_success_real_hook_argv_digest_and_cert_preserved() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("acme-good");
        let record = dir.join("hook-record.hex");
        let noise = "P116_GOOD_HOOK_STDOUT_STDERR_NOISE";
        let cfg = hook_cfg(&record, "0", noise);
        let server = TlsMockServer::start(Scenario::Good, "example.com");
        let storage = dir.join("storage");
        let account = load_account(&server, &storage).await.unwrap();
        assert_eq!(account.directory_url, server.url("/directory"));
        assert_eq!(account.kid, server.url("/acct/1"));
        assert_eq!(account.directory.new_nonce, server.url("/nonce"));
        assert_eq!(account.directory.new_account, server.url("/new-account"));
        assert_eq!(account.directory.new_order, server.url("/new-order"));
        account.disable_dns_propagation_wait_for_test();
        let obtained = obtain_certificate(&account, "example.com", ChallengeSolver::Dns01 { cfg: &cfg })
            .await
            .expect("full local DNS-01 flow must succeed");
        assert_eq!(obtained.cert_pem, SYNTHETIC_CERT_PEM, "successful certificate body must be preserved");
        assert!(obtained.key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(obtained.key_pem.trim_end().ends_with("-----END PRIVATE KEY-----"));

        let expected_digest = b64url(&Sha256::digest(format!("{}.{}", GOOD_TOKEN, account.thumbprint()).as_bytes()));
        let invocations = read_invocations(&record);
        assert_eq!(invocations.len(), 2, "present and cleanup must both invoke the hook");
        let prefix = vec![
            "--p116-record".to_string(),
            record.display().to_string(),
            "0".to_string(),
            noise.to_string(),
        ];
        let mut expected_present = prefix.clone();
        expected_present.extend([
            "present".to_string(),
            "_acme-challenge.example.com".to_string(),
            expected_digest.clone(),
        ]);
        let mut expected_cleanup = prefix;
        expected_cleanup.extend([
            "cleanup".to_string(),
            "_acme-challenge.example.com".to_string(),
            expected_digest.clone(),
        ]);
        assert_eq!(invocations[0], expected_present, "present argv must be byte-exact");
        assert_eq!(invocations[1], expected_cleanup, "cleanup argv must be byte-exact");
        assert_eq!(expected_digest.len(), 43, "base64url SHA-256 digest");
        assert!(!expected_digest.contains('='));

        let paths = server.paths();
        for expected in [
            "GET /directory",
            "HEAD /nonce",
            "POST /new-account",
            "POST /new-order",
            "POST /authz/1",
            "POST /chall/1",
            "POST /finalize/1",
            "POST /order/1",
            "POST /cert/1",
        ] {
            assert!(paths.contains(&expected.to_string()), "missing mock request {expected}; got {paths:?}");
        }
        assert_eq!(paths.iter().filter(|p| *p == "POST /authz/1").count(), 2, "initial authz + one valid poll");
        assert!(storage.join("accounts").join("p116-test@example.invalid.json").is_file());
        let new_order = server
            .requests()
            .into_iter()
            .find(|r| r.method == "POST" && r.path == "/new-order")
            .unwrap();
        let jws: Value = serde_json::from_slice(&new_order.body).unwrap();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws["payload"].as_str().unwrap())
            .unwrap();
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["identifiers"][0]["type"], "dns");
        assert_eq!(payload["identifiers"][0]["value"], "example.com");
    }

    #[tokio::test]
    async fn local_tls_mock_wildcard_authorizes_base_name_and_orders_wildcard() {
        let _env = lock_clean_hook_env();
        let outcome = run_dns_flow(Scenario::Good, "*.example.com", "0", "noise").await;
        let obtained = outcome.result.expect("valid wildcard flow must succeed");
        assert_eq!(obtained.cert_pem, SYNTHETIC_CERT_PEM);
        let invocations = read_invocations(&outcome.record);
        assert_eq!(invocations.len(), 2);
        assert_eq!(invocations[0][invocations[0].len() - 3], "present");
        assert_eq!(invocations[0][invocations[0].len() - 2], "_acme-challenge.example.com");
        assert_eq!(invocations[1][invocations[1].len() - 3], "cleanup");
        assert_eq!(invocations[1][invocations[1].len() - 2], "_acme-challenge.example.com");
        let order_req = outcome
            .server
            .requests()
            .into_iter()
            .find(|r| r.method == "POST" && r.path == "/new-order")
            .unwrap();
        let jws: Value = serde_json::from_slice(&order_req.body).unwrap();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws["payload"].as_str().unwrap())
            .unwrap();
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["identifiers"][0]["value"], "*.example.com");
        assert_eq!(
            outcome.server.paths().iter().filter(|p| *p == "POST /chall/1").count(),
            1
        );
    }

    #[tokio::test]
    async fn malformed_or_mismatched_server_authorization_identifiers_never_reach_hook() {
        let _env = lock_clean_hook_env();
        let cases: Vec<(Scenario, &str, &str)> = vec![
            (Scenario::AuthzIdentifier("evil.example.com".into()), "example.com", "evil.example.com"),
            (Scenario::AuthzIdentifier("sub.example.com".into()), "example.com", "sub.example.com"),
            (
                Scenario::AuthzIdentifier("P116_AUTHZ_SERVER_CANARY.example.com".into()),
                "example.com",
                "P116_AUTHZ_SERVER_CANARY",
            ),
            (Scenario::AuthzIdentifier("EXAMPLE.COM".into()), "example.com", "EXAMPLE.COM"),
            (Scenario::AuthzIdentifier("Example.com".into()), "example.com", "Example.com"),
            (Scenario::AuthzIdentifier("example.com.".into()), "example.com", "example.com."),
            (Scenario::AuthzIdentifier(" example.com".into()), "example.com", " example.com"),
            (Scenario::AuthzIdentifier("example.com ".into()), "example.com", "example.com "),
            (Scenario::AuthzIdentifier("example.com/evil".into()), "example.com", "example.com/evil"),
            (Scenario::AuthzIdentifier("example.com%2e".into()), "example.com", "example.com%2e"),
            (Scenario::AuthzIdentifier("bücher.example".into()), "example.com", "bücher.example"),
            (Scenario::AuthzIdentifier("*.example.com".into()), "*.example.com", "*.example.com"),
            (Scenario::AuthzIdentifier("*.example.com".into()), "example.com", "*.example.com"),
            (Scenario::AuthzIdentifierType("http".into()), "example.com", "http"),
            (Scenario::AuthzIdentifierType("DNS".into()), "example.com", "DNS"),
            (Scenario::AuthzIdentifierMissing, "example.com", ""),
        ];
        for (scenario, domain, canary) in cases {
            let label = format!("{scenario:?}");
            let outcome = run_dns_flow(scenario, domain, "0", "noise").await;
            let err = outcome.result.err().unwrap_or_else(|| panic!("scenario {label} must be rejected"));
            assert!(
                err.contains("authorization") || err.contains("identifier"),
                "authz rejection category expected for {label}: {err}"
            );
            if !canary.is_empty() && canary != "example.com" && canary != "http" && canary != "DNS" {
                assert!(!err.contains(canary), "error for {label} echoed server identifier {canary:?}: {err}");
            }
            assert!(!err.contains("P116_AUTHZ_ERROR_VALUE_CANARY"));
            assert!(
                read_invocations(&outcome.record).is_empty(),
                "hook must not run for invalid/mismatched server authz identifier ({label})"
            );
            let paths = outcome.server.paths();
            assert!(!paths.iter().any(|p| p == "POST /chall/1"), "no challenge notify for {label}: {paths:?}");
            assert!(!paths.iter().any(|p| p == "POST /finalize/1"), "no finalize for {label}");
        }
    }

    #[tokio::test]
    async fn invalid_challenge_tokens_are_rejected_before_hook_or_notify() {
        let _env = lock_clean_hook_env();
        let short = "A".repeat(21);
        let canary = "P116_TOKEN_SERVER_CANARY_5d1e";
        let cases: Vec<(String, &str)> = vec![
            (String::new(), ""),
            ("short".into(), "short"),
            (short, "AAAAAAAAAAAAAAAAAAAAA"),
            ("AAAAAAAAAAAAAAAAAAAAAA==".into(), "AAAAAAAAAAAAAAAAAAAAAA=="),
            ("AAAAAAAAAAAAAAAAAAAAA+".into(), "AAAAAAAAAAAAAAAAAAAAA+"),
            ("AAAAAAAAAAAAAAAAAAAAA/".into(), "AAAAAAAAAAAAAAAAAAAAA/"),
            ("AAAAAAAAAAAAAAAAAAAAA.".into(), "AAAAAAAAAAAAAAAAAAAAA."),
            ("AAAAAAAAAAAAAAAAAAAAA ".into(), "AAAAAAAAAAAAAAAAAAAAA "),
            ("AAAAAAAAAAAAAAAAAAAAA\n".into(), "AAAAAAAAAAAAAAAAAAAAA\n"),
            (format!("{canary}$(id)&echo"), canary),
            (format!("{canary}/../../etc/passwd"), canary),
            (format!("{canary}%2f%2e%2e"), canary),
            (format!("{canary}ü"), canary),
        ];
        for (token, canary_check) in cases {
            let label = token.escape_debug().to_string();
            let outcome = run_dns_flow(Scenario::Token(token), "example.com", "0", "noise").await;
            let err = outcome.result.err().unwrap_or_else(|| panic!("token {label} must be rejected"));
            assert!(err.contains("token"), "token rejection category expected for {label}: {err}");
            if !canary_check.is_empty() {
                assert!(!err.contains(canary_check), "token error leaked token fragment {canary_check:?}: {err}");
            }
            assert!(read_invocations(&outcome.record).is_empty(), "hook must not run for invalid token {label}");
            let paths = outcome.server.paths();
            assert!(!paths.iter().any(|p| p == "POST /chall/1"), "invalid token must not be POSTed/notified: {paths:?}");
            assert!(!paths.iter().any(|p| p == "POST /finalize/1"));
        }
    }

    #[tokio::test]
    async fn invalid_server_urls_are_rejected_before_request_or_hook() {
        let _env = lock_clean_hook_env();
        let plain = PlainCounter::start();
        let url_canary = "P116_URL_FIELD_CANARY_8c3d";
        // Authorization URL comes from the order and is validated before any authz request/hook.
        let outcome = run_dns_flow(Scenario::OrderAuthzUrl(plain.url("/order-authz")), "example.com", "0", "noise").await;
        let err = outcome.result.err().expect("order authz URL must be rejected");
        assert!(err.contains("authorization URL rejected"), "got {err}");
        assert!(read_invocations(&outcome.record).is_empty());
        let paths = outcome.server.paths();
        assert!(paths.contains(&"POST /new-order".to_string()));
        assert!(!paths.iter().any(|p| p.starts_with("POST /authz")), "invalid authz URL must not be requested: {paths:?}");
        assert_eq!(plain.hits(), 0);

        // Challenge URL from the authz is validated before hook or notify.
        for raw in [
            plain.url("/challenge"),
            format!("https://user:{url_canary}@127.0.0.1:1/challenge?token={url_canary}"),
            format!("https://127.0.0.1:1/challenge?token={url_canary}#frag"),
            format!("https://127.0.0.1:1/chal\\lenge?{url_canary}"),
            format!(" {}?{url_canary}", plain.url("/challenge")),
        ] {
            let outcome = run_dns_flow(Scenario::ChallengeUrl(raw), "example.com", "0", "noise").await;
            let err = outcome.result.err().expect("challenge URL must be rejected");
            assert!(err.contains("challenge URL rejected"), "got {err}");
            assert!(!err.contains(url_canary), "challenge URL error leaked canary: {err}");
            assert!(read_invocations(&outcome.record).is_empty(), "invalid challenge URL must not reach hook");
            assert!(!outcome.server.paths().iter().any(|p| p == "POST /chall/1"));
            assert_eq!(plain.hits(), 0);
        }

        // Finalize URL from the order is validated before the signed finalize request.
        let outcome = run_dns_flow(Scenario::FinalizeUrl(plain.url("/finalize")), "example.com", "0", "noise").await;
        let err = outcome.result.err().expect("finalize URL must be rejected");
        assert!(err.contains("finalize URL rejected"), "got {err}");
        let paths = outcome.server.paths();
        assert!(!paths.iter().any(|p| p == "POST /finalize/1"), "invalid finalize URL must not be requested: {paths:?}");
        assert_eq!(plain.hits(), 0);
        let hook_invocations = read_invocations(&outcome.record);
        assert_eq!(hook_invocations.len(), 2, "challenge hook already presented and cleaned up before finalize validation");
        assert_eq!(hook_invocations[0][hook_invocations[0].len() - 3], "present");
        assert_eq!(hook_invocations[1][hook_invocations[1].len() - 3], "cleanup");

        // Certificate URL from the valid order is validated before downloading it.
        for raw in [plain.url("/cert"), format!("https://user:{url_canary}@127.0.0.1:1/cert?token={url_canary}")] {
            let outcome = run_dns_flow(Scenario::CertUrl(raw), "example.com", "0", "noise").await;
            let err = outcome.result.err().expect("certificate URL must be rejected");
            assert!(err.contains("certificate URL rejected"), "got {err}");
            assert!(!err.contains(url_canary));
            assert!(!outcome.server.paths().iter().any(|p| p == "POST /cert/1"));
            assert_eq!(plain.hits(), 0);
            assert_eq!(read_invocations(&outcome.record).len(), 2);
        }
    }

    #[tokio::test]
    async fn plain_http_and_malformed_directory_urls_are_rejected_before_any_connection() {
        let plain = PlainCounter::start();
        let dir = unique_dir("acme-plain-http");
        let storage = dir.join("storage");
        let account_file = storage.join("accounts").join("p116-test@example.invalid.json");
        let invalid_urls = vec![
            plain.url("/directory"),
            format!("HTTP://127.0.0.1:{}/directory", plain.port),
            format!("Http://127.0.0.1:{}/directory", plain.port),
            format!("HtTp://127.0.0.1:{}/directory", plain.port),
            format!(" http://127.0.0.1:{}/directory", plain.port),
            format!("http://127.0.0.1:{}/directory ", plain.port),
            format!("ftp://127.0.0.1:{}/directory", plain.port),
            format!("http://user:pass@127.0.0.1:{}/directory", plain.port),
            format!("https://user:P116_USERINFO_CANARY@127.0.0.1:{}/directory", plain.port),
            format!("https://@127.0.0.1:{}/directory", plain.port),
            format!("https://127.0.0.1:{}/directory?token=P116_QUERY_CANARY#frag", plain.port),
            format!("https://127.0.0.1:{}/dir\\ectory", plain.port),
            format!("https://127.0.0.1:{}/directory\n", plain.port),
            String::new(),
        ];
        for raw in invalid_urls {
            // Call the public entry point directly: URL validation runs before the client build
            // and before any socket operation.
            let err = AcmeAccount::load_or_create(&storage, "p116-test@example.invalid", &raw)
                .await
                .err()
                .unwrap_or_else(|| panic!("directory URL {raw:?} must be rejected"));
            assert!(err.starts_with("ACME URL rejected:"), "URL category expected for {raw:?}: {err}");
            assert!(!err.contains("P116_USERINFO_CANARY"));
            assert!(!err.contains("P116_QUERY_CANARY"));
            assert!(!err.contains("127.0.0.1"));
            assert_eq!(plain.hits(), 0, "no plain HTTP listener connection may occur for {raw:?}");
            assert!(!account_file.exists());
        }
    }

    #[tokio::test]
    async fn directory_fields_and_raw_directory_responses_are_validated_with_safe_errors() {
        let plain = PlainCounter::start();
        let field_cases: Vec<(Scenario, &str)> = vec![
            (Scenario::DirectoryNewNonce(plain.url("/nonce")), "newNonce"),
            (
                Scenario::DirectoryNewNonce("https://user:pass@127.0.0.1:1/nonce?token=P116_DIR_FIELD_CANARY".into()),
                "newNonce",
            ),
            (Scenario::DirectoryNewAccount("HTTP://127.0.0.1:1/new-account".into()), "newAccount"),
            (
                Scenario::DirectoryNewAccount("https://user:P116_DIR_FIELD_CANARY@127.0.0.1:1/new-account".into()),
                "newAccount",
            ),
            (Scenario::DirectoryNewOrder("https://127.0.0.1:1/new-order#fragment".into()), "newOrder"),
            (Scenario::DirectoryNewOrder("https://127.0.0.1:1/new order".into()), "newOrder"),
            (Scenario::DirectoryNewOrder(" /relative/new-order".into()), "newOrder"),
        ];
        for (scenario, field) in field_cases {
            let dir = unique_dir("acme-dir-field");
            let storage = dir.join("storage");
            let server = TlsMockServer::start(scenario, "example.com");
            let err = load_account(&server, &storage)
                .await
                .err()
                .expect("invalid directory URL field must be rejected");
            assert!(err.contains(field), "error should identify the invalid directory field {field}: {err}");
            assert!(err.contains("rejected"), "safe URL category expected: {err}");
            assert!(!err.contains("P116_DIR_FIELD_CANARY"));
            assert!(!err.contains("pass@") && !err.contains("user:"));
            assert_eq!(
                server.paths(),
                vec!["GET /directory".to_string()],
                "only the directory GET may occur before all three fields are validated"
            );
            assert_eq!(plain.hits(), 0);
            assert!(!storage.join("accounts").join("p116-test@example.invalid.json").exists());
        }

        // Malformed JSON: neither the raw directory body nor serde detail may leak.
        let malformed_body = "{\"newNonce\":123,\"newAccount\":\"P116_DIRECTORY_BODY_CANARY\",\"newOrder\":\"x\"} trailing";
        let dir = unique_dir("acme-dir-malformed");
        let storage = dir.join("storage");
        let server = TlsMockServer::start(Scenario::DirectoryRaw(200, malformed_body.into()), "example.com");
        let err = load_account(&server, &storage).await.err().unwrap();
        assert_eq!(err, "invalid ACME directory JSON");
        assert!(!err.contains("P116_DIRECTORY_BODY_CANARY"));
        assert_eq!(server.paths(), vec!["GET /directory".to_string()]);
        assert!(!storage.exists(), "no account storage is created before the directory is fully valid");

        // Non-2xx directory response: only numeric status; malicious body is not read or echoed.
        for status in [301u16, 400, 500] {
            let dir = unique_dir("acme-dir-status");
            let storage = dir.join("storage");
            let body = format!("P116_DIRECTORY_BODY_CANARY status={}", status);
            let server = TlsMockServer::start(Scenario::DirectoryRaw(status, body), "example.com");
            let err = load_account(&server, &storage).await.err().unwrap();
            assert_eq!(err, format!("ACME directory request failed (HTTP {})", status));
            assert!(!err.contains("P116_DIRECTORY_BODY_CANARY"));
            assert_eq!(server.paths(), vec!["GET /directory".to_string()]);
        }
    }

    #[tokio::test]
    async fn directory_redirect_is_never_followed_even_for_https_to_http_downgrade() {
        let plain = PlainCounter::start();
        let dir = unique_dir("acme-dir-redirect");
        let storage = dir.join("storage");
        let downgrade = plain.url("/downgrade?token=P116_REDIRECT_URL_CANARY");
        let server = TlsMockServer::start(Scenario::DirectoryRedirect(downgrade), "example.com");
        let err = load_account(&server, &storage).await.err().unwrap();
        assert_eq!(err, "ACME directory request failed (HTTP 302)");
        assert!(!err.contains("P116_REDIRECT_URL_CANARY"));
        assert!(!err.contains("P116_REDIRECT_BODY_CANARY"));
        assert!(!err.contains("127.0.0.1"));
        assert_eq!(server.paths(), vec!["GET /directory".to_string()], "redirect target must not be requested");
        assert_eq!(plain.hits(), 0, "HTTPS->HTTP downgrade redirect must never contact the plain HTTP target");
        assert!(!storage.join("accounts").join("p116-test@example.invalid.json").exists());
    }

    #[tokio::test]
    async fn new_account_errors_and_invalid_location_are_safe_and_write_no_account() {
        let body_canary = "P116_NEWACCOUNT_BODY_CANARY_3f8e";
        for status in [400u16, 403, 500] {
            let dir = unique_dir("acme-new-account-error");
            let storage = dir.join("storage");
            let server = TlsMockServer::start(
                Scenario::NewAccountError(status, format!("{body_canary} raw-provider-value")),
                "example.com",
            );
            let err = load_account(&server, &storage).await.err().unwrap();
            assert_eq!(err, format!("ACME newAccount failed (HTTP {})", status));
            assert!(!err.contains(body_canary));
            assert!(!err.contains("raw-provider-value"));
            assert_eq!(
                server.paths(),
                vec!["GET /directory", "HEAD /nonce", "POST /new-account"],
                "only directory, nonce and the rejected newAccount request may occur"
            );
            assert!(!storage.join("accounts").join("p116-test@example.invalid.json").exists());
        }
        let dir = unique_dir("acme-new-account-location");
        let storage = dir.join("storage");
        let bad_location = "http://user:P116_LOCATION_CANARY@127.0.0.1:1/acct/1?token=P116_LOCATION_QUERY_CANARY";
        let server = TlsMockServer::start(Scenario::NewAccountLocation(bad_location.into()), "example.com");
        let err = load_account(&server, &storage).await.err().unwrap();
        assert_eq!(err, "ACME response Location header rejected");
        for canary in ["P116_LOCATION_CANARY", "P116_LOCATION_QUERY_CANARY", "127.0.0.1", "http://"] {
            assert!(!err.contains(canary), "Location error leaked {canary}: {err}");
        }
        assert_eq!(server.paths(), vec!["GET /directory", "HEAD /nonce", "POST /new-account"]);
        assert!(!storage.join("accounts").join("p116-test@example.invalid.json").exists());
    }

    #[tokio::test]
    async fn new_order_errors_and_redirects_are_safe_and_never_followed_or_hooked() {
        let _env = lock_clean_hook_env();
        let body_canary = "P116_NEWORDER_BODY_CANARY_6e2a";
        for status in [400u16, 500, 503] {
            let outcome = run_dns_flow(
                Scenario::NewOrderError(status, format!("{body_canary} raw-server-value")),
                "example.com",
                "0",
                "noise",
            )
            .await;
            let err = outcome.result.err().expect("newOrder error must be returned");
            assert_eq!(err, format!("ACME request failed (HTTP {})", status));
            assert!(!err.contains(body_canary));
            assert!(!err.contains("raw-server-value"));
            assert!(read_invocations(&outcome.record).is_empty(), "rejected newOrder must not invoke hook");
            let paths = outcome.server.paths();
            assert_eq!(
                paths,
                vec!["GET /directory", "HEAD /nonce", "POST /new-account", "POST /new-order"],
                "no authorization/challenge request may follow rejected newOrder"
            );
        }
        let redirect_target = "https://127.0.0.1:1/P116_NEWORDER_REDIRECT_CANARY?token=P116_REDIRECT_QUERY";
        let outcome = run_dns_flow(Scenario::NewOrderRedirect(redirect_target.into()), "example.com", "0", "noise").await;
        let err = outcome.result.err().expect("newOrder redirect must be rejected");
        assert_eq!(err, "ACME request failed (HTTP 307)");
        for canary in [
            "P116_NEWORDER_REDIRECT_CANARY",
            "P116_REDIRECT_QUERY",
            "P116_REDIRECT_BODY_CANARY",
            "127.0.0.1:1",
        ] {
            assert!(!err.contains(canary), "newOrder redirect error leaked {canary}: {err}");
        }
        assert!(read_invocations(&outcome.record).is_empty());
        let paths = outcome.server.paths();
        assert_eq!(paths, vec!["GET /directory", "HEAD /nonce", "POST /new-account", "POST /new-order"]);
        assert!(!paths.iter().any(|p| p.contains("REDIRECT")), "redirect target must never be requested");
    }

    #[tokio::test]
    async fn authz_notify_poll_finalize_and_cert_errors_are_safe_and_keep_cleanup() {
        let _env = lock_clean_hook_env();
        let body_canary = "P116_PROVIDER_BODY_CANARY_5a7c";
        let huge_body = format!("{}{}", body_canary, "X".repeat(200_000));
        let noise = "P116_ERROR_PATH_HOOK_NOISE_CANARY";
        let cases: Vec<(Scenario, &str, usize, &str)> = vec![
            (Scenario::AuthzHttpError(403, format!("{body_canary} authz-raw")), "HTTP 403", 0, "/authz/1"),
            (
                Scenario::ChallengeNotifyError(500, format!("{body_canary} notify-raw")),
                "HTTP 500",
                2,
                "/chall/1",
            ),
            (Scenario::AuthzStatusInvalid, "status invalid", 2, "/authz/1"),
            (Scenario::FinalizeError(422, format!("{body_canary} finalize-raw")), "HTTP 422", 2, "/finalize/1"),
            (Scenario::OrderPollError(503, format!("{body_canary} poll-raw")), "HTTP 503", 2, "/order/1"),
            (Scenario::OrderInvalid(format!("{body_canary} order-invalid")), "became invalid", 2, "/order/1"),
            (Scenario::CertDownloadError(500, huge_body), "HTTP 500", 2, "/cert/1"),
        ];
        for (scenario, expected, expected_hook_calls, endpoint) in cases {
            let label = format!("{scenario:?}");
            let outcome = run_dns_flow(scenario, "example.com", "0", noise).await;
            let err = outcome.result.err().expect(&format!("scenario {label} must fail"));
            assert!(err.contains(expected), "scenario {label}: expected {expected:?} in safe error, got {err:?}");
            for canary in [
                body_canary,
                "authz-raw",
                "notify-raw",
                "finalize-raw",
                "poll-raw",
                "order-invalid",
                "P116_AUTHZ_ERROR_VALUE_CANARY",
                "P116_UNEXPECTED_PATH_CANARY",
                noise,
                GOOD_TOKEN,
                "-----BEGIN PRIVATE KEY-----",
                "_acme-challenge.example.com",
            ] {
                assert!(!err.contains(canary), "scenario {label}: error leaked {canary:?}: {err}");
            }
            let paths = outcome.server.paths();
            assert!(paths.iter().any(|p| p == &format!("POST {}", endpoint)), "scenario {label}: expected request to {endpoint}: {paths:?}");
            let invocations = read_invocations(&outcome.record);
            assert_eq!(invocations.len(), expected_hook_calls, "scenario {label}: hook calls");
            if expected_hook_calls == 2 {
                let present = &invocations[0];
                let cleanup = &invocations[1];
                assert_eq!(present[present.len() - 3], "present", "scenario {label}");
                assert_eq!(cleanup[cleanup.len() - 3], "cleanup", "scenario {label}: cleanup must run on failure");
                assert_eq!(present[present.len() - 2], "_acme-challenge.example.com");
                assert_eq!(cleanup[cleanup.len() - 2], "_acme-challenge.example.com");
                assert_eq!(present[present.len() - 1], cleanup[cleanup.len() - 1], "cleanup must receive the same digest");
                assert_eq!(present[present.len() - 1].len(), 43);
            }
            if label.contains("AuthzHttpError") {
                assert_eq!(paths.iter().filter(|p| *p == "POST /authz/1").count(), 1);
            }
            if label.contains("ChallengeNotifyError") {
                assert!(!paths.iter().any(|p| p == "POST /finalize/1"));
                assert_eq!(paths.iter().filter(|p| *p == "POST /authz/1").count(), 1, "failed notify must not poll");
            }
            if label.contains("FinalizeError") || label.contains("OrderPollError") || label.contains("OrderInvalid") || label.contains("CertDownloadError") {
                assert!(paths.iter().any(|p| p == "POST /finalize/1"), "scenario {label}: reaches finalize");
            }
            if label.contains("AuthzStatusInvalid") {
                assert!(!paths.iter().any(|p| p == "POST /finalize/1"), "invalid authz must not finalize");
                assert_eq!(paths.iter().filter(|p| *p == "POST /authz/1").count(), 2, "initial authz + invalid poll");
            }
            if label.contains("CertDownloadError") {
                assert!(!err.contains("BEGIN CERTIFICATE"));
            }
        }
    }

    #[tokio::test]
    async fn cleanup_failure_after_valid_issuance_is_nonfatal_and_does_not_contaminate_certificate() {
        let _env = lock_clean_hook_env();
        let noise = "P116_CLEANUP_FAILURE_NOISE_CANARY";
        let outcome = run_dns_flow(Scenario::Good, "example.com", "fail-cleanup", noise).await;
        let obtained = outcome
            .result
            .expect("a cleanup hook failure must not discard a validly issued certificate");
        assert_eq!(obtained.cert_pem, SYNTHETIC_CERT_PEM);
        assert!(obtained.key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        for output in [&obtained.cert_pem, &obtained.key_pem] {
            assert!(!output.contains(noise));
        }
        assert!(obtained.cert_pem.contains("P116-LOCAL-MOCK-SYNTHETIC-CERT"));
        let invocations = read_invocations(&outcome.record);
        assert_eq!(invocations.len(), 2);
        let present = &invocations[0];
        let cleanup = &invocations[1];
        assert_eq!(present[present.len() - 3], "present");
        assert_eq!(cleanup[cleanup.len() - 3], "cleanup");
        assert_eq!(present[present.len() - 1], cleanup[cleanup.len() - 1], "cleanup attempted with same TXT digest");
        // The cleanup helper exited 9; its stdout/stderr canary and argv never reach the result.
        assert!(!format!("{:?}", outcome.storage).contains(noise));
    }

    fn offline_account() -> AcmeAccount {
        let key = SecretKey::random(&mut OsRng);
        let thumbprint = AcmeAccount::compute_thumbprint(&key);
        AcmeAccount {
            http: production_http_client(Duration::from_secs(2)).unwrap(),
            directory_url: "https://127.0.0.1:1/directory".into(),
            directory: Directory {
                new_nonce: "https://127.0.0.1:1/nonce".into(),
                new_account: "https://127.0.0.1:1/new-account".into(),
                new_order: "https://127.0.0.1:1/new-order".into(),
            },
            key,
            kid: "https://127.0.0.1:1/acct/1".into(),
            thumbprint,
            nonce: Mutex::new(None),
            test_skip_dns_propagation_wait: std::sync::atomic::AtomicBool::new(true),
        }
    }

    #[tokio::test]
    async fn post_validates_url_before_nonce_or_signing_and_transport_errors_never_echo_urls() {
        let account = offline_account();
        let canary = "P116_POST_URL_CANARY_2bc7";
        let invalid_urls = vec![
            format!("http://user:{canary}@127.0.0.1:1/x?token={canary}"),
            format!("https://user:{canary}@127.0.0.1:1/x?token={canary}"),
            format!("https://127.0.0.1:1/x?token={canary}#fragment"),
            format!("https://127.0.0.1:1/x?token={canary}\n"),
            format!("https://127.0.0.1:1\\x?token={canary}"),
            " http://127.0.0.1:1/x".into(),
            "https://".into(),
            "relative/path".into(),
        ];
        for raw in invalid_urls {
            let err = account
                .post(&raw, Some(&json!({"probe": canary})), false)
                .await
                .err()
                .expect("post must reject invalid URLs before signing");
            assert!(err.starts_with("ACME URL rejected:"), "expected pre-network URL rejection, got {err}");
            assert!(!err.contains(canary), "post URL error leaked canary: {err}");
            assert!(!err.contains("ACME newNonce"), "must not reach nonce/network/signing: {err}");
        }
        // A clean URL proceeds to transport, whose error is reduced to a fixed category with no
        // directory URL, request URL, query token or host.
        let err = account
            .post(
                &format!("https://127.0.0.1:1/very-secret-path?token={canary}"),
                Some(&json!({"probe": canary})),
                false,
            )
            .await
            .err()
            .expect("closed local port transport must fail");
        assert!(err.starts_with("ACME newNonce request failed ("), "transport category expected, got {err}");
        assert!(
            err.contains("connect") || err.contains("transport") || err.contains("timeout"),
            "got {err}"
        );
        for secret in [canary, "127.0.0.1", "very-secret-path", "token=", "/nonce"] {
            assert!(!err.contains(secret), "transport error leaked {secret:?}: {err}");
        }
        // Invalid POST-as-GET URLs are equally rejected before requesting a nonce.
        let err = account
            .post_as_get(&format!("http://127.0.0.1:1/x?token={canary}"))
            .await
            .err()
            .expect("POST-as-GET invalid URL must be rejected");
        assert!(err.starts_with("ACME URL rejected:"));
        assert!(!err.contains(canary));
    }

    #[tokio::test]
    async fn transport_failure_does_not_echo_directory_url_query_canary() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let canary = "P116_TRANSPORT_QUERY_CANARY_44af";
        let raw = format!("https://127.0.0.1:{}/directory?token={}", port, canary);
        let dir = unique_dir("acme-transport-error");
        let storage = dir.join("storage");
        let err = AcmeAccount::load_or_create(&storage, "p116-test@example.invalid", &raw)
            .await
            .err()
            .expect("connection to a closed local port must fail");
        assert!(err.starts_with("ACME directory fetch failed ("), "fixed category expected, got {err}");
        assert!(err.contains("connect") || err.contains("transport"), "got {err}");
        for secret in [canary, "token=", "127.0.0.1", "/directory", "https://"] {
            assert!(!err.contains(secret), "transport error leaked {secret:?}: {err}");
        }
        assert!(!storage.exists());
    }

    #[tokio::test]
    async fn dns01_invalid_requested_identifiers_never_reach_network_or_hook() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("acme-invalid-requested");
        let record = dir.join("hook-record.hex");
        let marker = dir.join("p116-marker.txt");
        let cfg = hook_cfg(&record, "0", "noise");
        let account = offline_account();
        let cases = vec![
            "Example.com".to_string(),
            "example.com.".to_string(),
            " example.com".to_string(),
            "example.com ".to_string(),
            "example.com\n".to_string(),
            "example.com;echo".to_string(),
            format!("example.com & echo P116> {}", marker.display()),
            "*.EXAMPLE.COM".to_string(),
            "*".to_string(),
            "*.com".to_string(),
            "*.*.example.com".to_string(),
            "www.*.example.com".to_string(),
            "exa_mple.example.com".to_string(),
            "_acme-challenge.example.com".to_string(),
            "example.com/path".to_string(),
            "example.com\\path".to_string(),
            "example.com%2f".to_string(),
            "example.com:443".to_string(),
            "bücher.example".to_string(),
            "例子.测试".to_string(),
            "localhost".to_string(),
            "".to_string(),
            format!("{}.example.com", "a".repeat(64)),
            format!("{}.example.com", "a".repeat(240)),
            format!("{}.example.com", "a".repeat(238)),
        ];
        for bad in cases {
            let err = obtain_certificate(&account, &bad, ChallengeSolver::Dns01 { cfg: &cfg })
                .await
                .err()
                .unwrap_or_else(|| panic!("identifier {bad:?} must be rejected before newOrder"));
            assert!(
                err.starts_with("invalid ACME identifier:") || err.starts_with("invalid DNS-01"),
                "pre-network validation category expected for {bad:?}: {err}"
            );
            assert!(!err.contains("newOrder returned") && !err.contains("nonce"), "must not reach network: {err}");
            if bad.len() > 8 && bad.len() < 235 {
                assert!(!err.contains(&bad), "error must not echo the rejected identifier: {err}");
            }
        }
        assert!(read_invocations(&record).is_empty(), "invalid requested identifier must never invoke hook");
        assert!(!marker.exists());
    }
}
