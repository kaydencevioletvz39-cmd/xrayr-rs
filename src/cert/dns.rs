//! DNS-01 providers for ACME: Cloudflare, Alibaba Cloud DNS (alidns) and an external exec hook.
//!
//! Environment variables come from `CertConfig.DNSEnv` (case-insensitive) or the process env:
//! - cloudflare: CLOUDFLARE_DNS_API_TOKEN (or CF_API_TOKEN / CLOUDFLARE_API_TOKEN)
//! - alidns: ALICLOUD_ACCESS_KEY (or ALICLOUD_ACCESS_KEY_ID) + ALICLOUD_SECRET_KEY (or ALICLOUD_ACCESS_KEY_SECRET)
//! - exec/manual: DNS_HOOK (a command; invoked as `<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>`)

use crate::config::CertConfig;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn lookup_env(cfg: &CertConfig, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some((_, v)) = cfg.dns_env.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            if !v.is_empty() {
                return Some(v.clone());
            }
        }
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("XrayR-rs/0.9.4")
        .build()
        .map_err(|e| format!("build http client failed: {}", e))
}

/// Create the TXT record. Returns an opaque cleanup token (provider specific).
pub async fn present(cfg: &CertConfig, fqdn: &str, value: &str) -> Result<Option<String>, String> {
    let provider = cfg.provider.trim().to_lowercase();
    match provider.as_str() {
        "exec" | "manual" | "hook" | "exec-hook" => {
            let hook = lookup_env(cfg, &["DNS_HOOK"]).ok_or_else(|| "DNS provider 'exec' requires DNS_HOOK".to_string())?;
            run_hook(&hook, "present", fqdn, value).await?;
            Ok(None)
        }
        "cloudflare" => cloudflare_present(cfg, fqdn, value).await.map(Some),
        "alidns" | "aliyun" => alidns_present(cfg, fqdn, value).await.map(Some),
        other => Err(format!(
            "unsupported DNS provider '{}' (supported: cloudflare, alidns, exec/manual with DNS_HOOK)",
            other
        )),
    }
}

pub async fn cleanup(cfg: &CertConfig, fqdn: &str, value: &str, token: Option<&str>) -> Result<(), String> {
    let provider = cfg.provider.trim().to_lowercase();
    match provider.as_str() {
        "exec" | "manual" | "hook" | "exec-hook" => {
            let hook = lookup_env(cfg, &["DNS_HOOK"]).ok_or_else(|| "DNS provider 'exec' requires DNS_HOOK".to_string())?;
            run_hook(&hook, "cleanup", fqdn, value).await
        }
        "cloudflare" => cloudflare_cleanup(cfg, token).await,
        "alidns" | "aliyun" => alidns_cleanup(cfg, token).await,
        other => Err(format!("unsupported DNS provider '{}'", other)),
    }
}

async fn run_hook(hook: &str, action: &str, fqdn: &str, value: &str) -> Result<(), String> {
    let cmdline = format!("{} {} {} {}", hook, action, fqdn, value);
    let status = if cfg!(windows) {
        tokio::process::Command::new("cmd")
            .arg("/C")
            .arg(&cmdline)
            .status()
            .await
            .map_err(|e| format!("run DNS_HOOK failed: {}", e))?
    } else {
        tokio::process::Command::new("sh")
            .arg("-c")
            .arg(&cmdline)
            .status()
            .await
            .map_err(|e| format!("run DNS_HOOK failed: {}", e))?
    };
    if !status.success() {
        return Err(format!("DNS_HOOK '{}' exited with {}", cmdline, status));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cloudflare
// ---------------------------------------------------------------------------

fn base_domain(fqdn: &str) -> String {
    fqdn.trim_start_matches("_acme-challenge.").trim_end_matches('.').to_string()
}

async fn cloudflare_find_zone(client: &reqwest::Client, token: &str, domain: &str) -> Result<(String, String), String> {
    let labels: Vec<&str> = domain.split('.').collect();
    for skip in 0..labels.len().saturating_sub(1) {
        let candidate = labels[skip..].join(".");
        let resp = client
            .get("https://api.cloudflare.com/client/v4/zones")
            .query(&[("name", candidate.as_str())])
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("cloudflare zones request failed: {}", e))?;
        let v: Value = resp.json().await.map_err(|e| format!("cloudflare invalid json: {}", e))?;
        if v.get("success").and_then(|s| s.as_bool()) == Some(true) {
            if let Some(zone) = v.get("result").and_then(|r| r.as_array()).and_then(|a| a.first()) {
                if let Some(id) = zone.get("id").and_then(|i| i.as_str()) {
                    return Ok((id.to_string(), candidate));
                }
            }
        }
    }
    Err(format!("cloudflare: no zone found for {}", domain))
}

async fn cloudflare_present(cfg: &CertConfig, fqdn: &str, value: &str) -> Result<String, String> {
    let token = lookup_env(cfg, &["CLOUDFLARE_DNS_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"])
        .ok_or_else(|| "cloudflare DNS provider requires CLOUDFLARE_DNS_API_TOKEN".to_string())?;
    let client = http_client()?;
    let (zone_id, _zone_name) = cloudflare_find_zone(&client, &token, &base_domain(fqdn)).await?;
    let resp = client
        .post(format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records", zone_id))
        .bearer_auth(&token)
        .json(&json!({"type": "TXT", "name": fqdn, "content": value, "ttl": 120}))
        .send()
        .await
        .map_err(|e| format!("cloudflare create record failed: {}", e))?;
    let v: Value = resp.json().await.map_err(|e| format!("cloudflare invalid json: {}", e))?;
    if v.get("success").and_then(|s| s.as_bool()) != Some(true) {
        return Err(format!("cloudflare create record failed: {}", v));
    }
    let record_id = v
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|i| i.as_str())
        .ok_or_else(|| format!("cloudflare create record returned no id: {}", v))?;
    Ok(format!("{}|{}", zone_id, record_id))
}

async fn cloudflare_cleanup(cfg: &CertConfig, token: Option<&str>) -> Result<(), String> {
    let Some(token) = token else { return Ok(()) };
    let (zone_id, record_id) = token.split_once('|').ok_or_else(|| "invalid cloudflare cleanup token".to_string())?;
    let api_token = lookup_env(cfg, &["CLOUDFLARE_DNS_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"])
        .ok_or_else(|| "cloudflare DNS provider requires CLOUDFLARE_DNS_API_TOKEN".to_string())?;
    let client = http_client()?;
    let resp = client
        .delete(format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}", zone_id, record_id))
        .bearer_auth(&api_token)
        .send()
        .await
        .map_err(|e| format!("cloudflare delete record failed: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("cloudflare delete record returned {}", resp.status()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Alibaba Cloud DNS (alidns) - RPC style API with HMAC-SHA1 signature
// ---------------------------------------------------------------------------

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 1460);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Public wrapper around the civil-date conversion (used by log formatting).
pub fn civil_from_days_pub(days: i64) -> (i64, u32, u32) {
    civil_from_days(days)
}

pub fn utc_timestamp() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn alidns_sign(secret: &str, params: &BTreeMap<String, String>) -> String {
    let canonical: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect();
    let canonical = canonical.join("&");
    let string_to_sign = format!("GET&%2F&{}", percent_encode(&canonical));
    let mut mac = Hmac::<Sha1>::new_from_slice(format!("{}&", secret).as_bytes()).expect("hmac accepts any key length");
    mac.update(string_to_sign.as_bytes());
    let sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    format!("{}&Signature={}", canonical, percent_encode(&sig))
}

fn alidns_creds(cfg: &CertConfig) -> Result<(String, String), String> {
    let id = lookup_env(cfg, &["ALICLOUD_ACCESS_KEY", "ALICLOUD_ACCESS_KEY_ID", "ALIYUN_ACCESS_KEY_ID"])
        .ok_or_else(|| "alidns provider requires ALICLOUD_ACCESS_KEY".to_string())?;
    let secret = lookup_env(cfg, &["ALICLOUD_SECRET_KEY", "ALICLOUD_ACCESS_KEY_SECRET", "ALIYUN_ACCESS_KEY_SECRET"])
        .ok_or_else(|| "alidns provider requires ALICLOUD_SECRET_KEY".to_string())?;
    Ok((id, secret))
}

async fn alidns_call(client: &reqwest::Client, id: &str, secret: &str, action: &str, extra: &[(&str, &str)]) -> Result<Value, String> {
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    params.insert("Format".into(), "JSON".into());
    params.insert("Version".into(), "2015-01-09".into());
    params.insert("AccessKeyId".into(), id.to_string());
    params.insert("SignatureMethod".into(), "HMAC-SHA1".into());
    params.insert("SignatureVersion".into(), "1.0".into());
    params.insert("SignatureNonce".into(), format!("xrayr-{}-{}", utc_timestamp(), rand::random::<u64>()));
    params.insert("Timestamp".into(), utc_timestamp());
    params.insert("Action".into(), action.to_string());
    for (k, v) in extra {
        params.insert((*k).to_string(), (*v).to_string());
    }
    let query = alidns_sign(secret, &params);
    let url = format!("https://alidns.aliyuncs.com/?{}", query);
    let resp = client.get(&url).send().await.map_err(|e| format!("alidns {} request failed: {}", action, e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let v: Value = serde_json::from_str(&text).map_err(|_| format!("alidns {} returned {}: {}", action, status, text))?;
    if let Some(code) = v.get("Code").and_then(|c| c.as_str()) {
        if !code.is_empty() {
            return Err(format!("alidns {} error: {} {}", action, code, v.get("Message").cloned().unwrap_or(Value::Null)));
        }
    }
    Ok(v)
}

async fn alidns_present(cfg: &CertConfig, fqdn: &str, value: &str) -> Result<String, String> {
    let (id, secret) = alidns_creds(cfg)?;
    let client = http_client()?;
    let domain = base_domain(fqdn);
    let labels: Vec<&str> = domain.split('.').collect();
    let mut zone = None;
    for skip in 0..labels.len().saturating_sub(1) {
        let candidate = labels[skip..].join(".");
        if alidns_call(&client, &id, &secret, "DescribeDomainRecords", &[("DomainName", &candidate), ("PageSize", "1")])
            .await
            .is_ok()
        {
            zone = Some(candidate);
            break;
        }
    }
    let zone = zone.ok_or_else(|| format!("alidns: no hosted zone found for {}", domain))?;
    let rr = fqdn.trim_end_matches(&zone).trim_end_matches('.');
    let resp = alidns_call(
        &client,
        &id,
        &secret,
        "AddDomainRecord",
        &[("DomainName", &zone), ("RR", rr), ("Type", "TXT"), ("Value", value), ("TTL", "600")],
    )
    .await?;
    let record_id = resp
        .get("RecordId")
        .and_then(|r| r.as_str())
        .ok_or_else(|| format!("alidns AddDomainRecord returned no RecordId: {}", resp))?
        .to_string();
    Ok(record_id)
}

async fn alidns_cleanup(cfg: &CertConfig, token: Option<&str>) -> Result<(), String> {
    let Some(record_id) = token else { return Ok(()) };
    let (id, secret) = alidns_creds(cfg)?;
    let client = http_client()?;
    alidns_call(&client, &id, &secret, "DeleteDomainRecord", &[("RecordId", record_id)]).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3986_encoding() {
        assert_eq!(percent_encode("a b*c~d/e"), "a%20b%2Ac~d%2Fe");
        assert_eq!(percent_encode("2015-01-09"), "2015-01-09");
    }

    #[test]
    fn timestamp_format() {
        let ts = utc_timestamp();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[10..11], "T");
    }

    #[test]
    fn alidns_signature_is_deterministic_and_contains_signature() {
        let mut params = BTreeMap::new();
        params.insert("Action".to_string(), "AddDomainRecord".to_string());
        params.insert("DomainName".to_string(), "example.com".to_string());
        let q1 = alidns_sign("secret", &params);
        let q2 = alidns_sign("secret", &params);
        assert_eq!(q1, q2);
        assert!(q1.contains("Signature="));
        assert!(q1.starts_with("Action=AddDomainRecord&DomainName=example.com&Signature="));
    }

    #[test]
    fn base_domain_strips_challenge_prefix() {
        assert_eq!(base_domain("_acme-challenge.node1.example.com"), "node1.example.com");
    }
}
