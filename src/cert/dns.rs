//! DNS-01 providers for ACME: Cloudflare, Alibaba Cloud DNS (alidns) and an external exec hook.
//!
//! Environment variables come from `CertConfig.DNSEnv` (case-insensitive) or the process env:
//! - cloudflare: CLOUDFLARE_DNS_API_TOKEN (or CF_API_TOKEN / CLOUDFLARE_API_TOKEN)
//! - alidns: ALICLOUD_ACCESS_KEY (or ALICLOUD_ACCESS_KEY_ID) + ALICLOUD_SECRET_KEY (or ALICLOUD_ACCESS_KEY_SECRET)
//! - exec/manual: `CertConfig.DNSHookArgv: [program, fixed args...]` (P1-16). The program is
//!   spawned directly with no shell and receives three extra independent arguments:
//!   `present <fqdn> <value>` or `cleanup <fqdn> <value>`.
//!   Legacy `DNS_HOOK` is accepted only as one bare executable name or absolute executable path
//!   (no whitespace, quotes, shell metacharacters or control characters); it is executed with
//!   `Command::new` directly, never through `cmd`/`sh`. Anything else is rejected with a safe
//!   migration error pointing at `DNSHookArgv`. Setting both typed argv and legacy `DNS_HOOK`
//!   is an ambiguous configuration and is rejected before spawning anything.
//!
//! P1-16 error hygiene: hook argv, program path, FQDN, TXT token, raw environment values,
//! provider response bodies and transport error Display strings are never included in errors
//! or logs. Errors contain only fixed categories, HTTP status numbers and exit codes.

use crate::config::CertConfig;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::acme::validate_dns01_fqdn;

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
        .user_agent("XrayR-rs/0.9.7")
        // P1-16: DNS provider APIs are never followed across redirects (no downgrade or
        // credential forwarding to another location).
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "DNS provider HTTP client initialization failed".to_string())
}

// ---------------------------------------------------------------------------
// P1-16 exec hook: direct argv only
// ---------------------------------------------------------------------------

/// Names that would turn a "hook" back into a shell/command interpreter. The hook program must
/// be a dedicated executable; operator-controlled fixed arguments are literal data, not shell
/// source. Basenames are compared ASCII-lowercase after stripping trailing Windows dots/spaces.
const FORBIDDEN_HOOK_INTERPRETERS: &[&str] = &[
    "cmd",
    "cmd.exe",
    "cmd.com",
    "command.com",
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "dash",
    "dash.exe",
    "ash",
    "ash.exe",
    "zsh",
    "zsh.exe",
    "ksh",
    "ksh.exe",
    "csh",
    "csh.exe",
    "tcsh",
    "tcsh.exe",
    "fish",
    "fish.exe",
    "busybox",
    "busybox.exe",
    "env",
    "env.exe",
    "powershell",
    "powershell.exe",
    "powershell_ise",
    "powershell_ise.exe",
    "pwsh",
    "pwsh.exe",
    "wsl",
    "wsl.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
    "py",
    "py.exe",
    "pyw",
    "pyw.exe",
    "node.exe",
    "nodejs",
    "nodejs.exe",
    "bun.exe",
    "deno.exe",
    "perl.exe",
    "ruby.exe",
    "php.exe",
    "php-cgi.exe",
    "lua.exe",
    "luajit.exe",
    "tclsh.exe",
    "osascript.exe",
    "java.exe",
    "javaw.exe",
    "jshell.exe",
];

/// Versioned/aliased script hosts are denied conservatively by lowercase basename prefix
/// (for example `python3.12.exe`, `node20`, `ruby3.3`, `java17`, `lua5.4`). This deny list is a
/// defence-in-depth guard for the managed hook configuration, not a claim to enumerate every
/// executable on the host: the program itself remains trusted operator configuration and must
/// be a dedicated hook executable, never a language runtime used with inline code arguments.
const FORBIDDEN_HOOK_INTERPRETER_PREFIXES: &[&str] = &[
    "python", "pypy", "node", "bun", "deno", "perl", "ruby", "php", "lua", "luajit", "tclsh", "wish", "osascript", "java",
    "jshell", "qjs", "quickjs", "groovy", "scala", "kotlin", "julia", "guile", "racket", "ocaml", "rscript", "pwsh",
    "powershell",
];

/// Windows implicitly starts a script host for these extensions even through CreateProcess.
/// They are rejected as hook programs on every platform so a configuration cannot silently
/// acquire a shell/interpreter wrapper depending on the host OS.
const FORBIDDEN_HOOK_SCRIPT_EXTENSIONS: &[&str] = &[
    ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi",
];

#[derive(Clone)]
struct HookCommand {
    program: String,
    fixed_args: Vec<String>,
}

fn hook_basename(program: &str) -> String {
    let base = program.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(program);
    base.to_ascii_lowercase().trim_end_matches([' ', '.']).to_string()
}

fn is_forbidden_hook_interpreter(program: &str) -> bool {
    let base = hook_basename(program);
    FORBIDDEN_HOOK_INTERPRETERS.iter().any(|name| *name == base)
        || FORBIDDEN_HOOK_INTERPRETER_PREFIXES.iter().any(|prefix| base.starts_with(prefix))
        || FORBIDDEN_HOOK_SCRIPT_EXTENSIONS.iter().any(|ext| base.ends_with(ext))
}

/// A colon is permitted only as a Windows drive prefix (`C:\...` / `C:/...`). Anywhere else it
/// is rejected so NTFS alternate data streams (`python.exe:stream`, `C:\x\cmd.exe:foo`) or
/// drive-relative spellings can never select an interpreter/stream behind an allowed basename.
fn has_forbidden_hook_colon(program: &str) -> bool {
    let bytes = program.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let drive_prefix = i == 1
                && bytes[0].is_ascii_alphabetic()
                && matches!(bytes.get(2), Some(b'\\') | Some(b'/'));
            if !drive_prefix {
                return true;
            }
        }
    }
    false
}

fn validate_hook_program(program: &str, legacy: bool) -> Result<(), String> {
    if program.is_empty() {
        return Err(if legacy {
            "legacy DNS_HOOK is empty; migrate to DNSHookArgv: [program, fixed args...]".to_string()
        } else {
            "DNSHookArgv program must not be empty".to_string()
        });
    }
    if program.trim().is_empty() {
        return Err("DNSHookArgv program must not be blank; configure a dedicated executable program".to_string());
    }
    if program.contains('\0') {
        return Err("DNS hook program contains a NUL byte and cannot be executed".to_string());
    }
    if legacy && program.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '\\' | ':'))) {
        return Err(
            "legacy DNS_HOOK only accepts a single bare executable name or absolute executable path without whitespace, quotes, shell metacharacters or control characters; migrate to DNSHookArgv: [program, fixed args...]"
                .to_string(),
        );
    }
    if !legacy && program.chars().any(|c| c.is_control()) {
        return Err("DNSHookArgv program path must not contain control characters".to_string());
    }
    if has_forbidden_hook_colon(program) {
        return Err(
            "DNS hook program must not contain ':' except as an absolute Windows drive prefix; alternate data streams and drive-relative paths are forbidden"
                .to_string(),
        );
    }
    let has_separator = program.contains('/') || program.contains('\\');
    let is_bare_name = !has_separator;
    if !is_bare_name && !Path::new(program).is_absolute() {
        return Err(if legacy {
            "legacy DNS_HOOK must be a bare executable name found on PATH or an absolute executable path; migrate to DNSHookArgv: [program, fixed args...]"
                .to_string()
        } else {
            "DNSHookArgv program must be a bare executable name found on PATH or an absolute executable path".to_string()
        });
    }
    if program.ends_with('/') || program.ends_with('\\') {
        return Err("DNS hook program path must not end with a directory separator".to_string());
    }
    if is_forbidden_hook_interpreter(program) {
        return Err(
            "DNS hook program must be a dedicated hook executable, not a shell, command interpreter or script host; configure the hook executable itself in DNSHookArgv: [program, fixed args...]"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_new_hook_argv(argv: &[String]) -> Result<(), String> {
    let Some((program, fixed_args)) = argv.split_first() else {
        return Err("DNSHookArgv must contain a program as its first element".to_string());
    };
    validate_hook_program(program, false)?;
    for arg in fixed_args {
        if arg.contains('\0') {
            return Err("DNSHookArgv fixed argument contains a NUL byte and cannot be passed to a process".to_string());
        }
    }
    Ok(())
}

fn ambiguous_hook_error() -> String {
    "ambiguous DNS hook configuration: DNSHookArgv and legacy DNS_HOOK are both set; configure only DNSHookArgv: [program, fixed args...] and remove DNS_HOOK".to_string()
}

/// Reject malformed/ambiguous typed argv before any provider match or network operation.
fn validate_configured_hook(cfg: &CertConfig) -> Result<(), String> {
    if !cfg.dns_hook_argv.is_empty() {
        validate_new_hook_argv(&cfg.dns_hook_argv)?;
        if lookup_env(cfg, &["DNS_HOOK"]).is_some() {
            return Err(ambiguous_hook_error());
        }
    }
    Ok(())
}

fn resolve_hook(cfg: &CertConfig) -> Result<HookCommand, String> {
    let legacy = lookup_env(cfg, &["DNS_HOOK"]);
    if let Some((program, fixed_args)) = cfg.dns_hook_argv.split_first() {
        if legacy.is_some() {
            return Err(ambiguous_hook_error());
        }
        validate_new_hook_argv(&cfg.dns_hook_argv)?;
        return Ok(HookCommand {
            program: program.clone(),
            fixed_args: fixed_args.to_vec(),
        });
    }
    match legacy {
        Some(program) => {
            validate_hook_program(&program, true).map_err(|e| {
                if e.contains("DNSHookArgv") {
                    e
                } else {
                    format!("{}; migrate to DNSHookArgv: [program, fixed args...]", e)
                }
            })?;
            Ok(HookCommand {
                program,
                fixed_args: Vec::new(),
            })
        }
        None => Err(
            "DNS provider 'exec' requires DNSHookArgv: [program, fixed args...] (legacy DNS_HOOK only accepts a single executable name or absolute path)"
                .to_string(),
        ),
    }
}

fn io_error_category(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::InvalidInput => "invalid_input",
        std::io::ErrorKind::TimedOut => "timeout",
        std::io::ErrorKind::Interrupted => "interrupted",
        std::io::ErrorKind::WouldBlock => "would_block",
        _ => "io_error",
    }
}

/// Create the TXT record. Returns an opaque cleanup token (provider specific).
pub async fn present(cfg: &CertConfig, fqdn: &str, value: &str) -> Result<Option<String>, String> {
    // Defense in depth: public callers get the same canonical FQDN and typed-argv checks as
    // the ACME flow, before provider selection/network/hook execution.
    validate_dns01_fqdn(fqdn)?;
    validate_configured_hook(cfg)?;
    let provider = cfg.provider.trim().to_lowercase();
    match provider.as_str() {
        "exec" | "manual" | "hook" | "exec-hook" => {
            let hook = resolve_hook(cfg)?;
            run_hook(&hook, "present", fqdn, value).await?;
            Ok(None)
        }
        "cloudflare" => cloudflare_present(cfg, fqdn, value).await.map(Some),
        "alidns" | "aliyun" => alidns_present(cfg, fqdn, value).await.map(Some),
        _ => Err("unsupported DNS provider (supported: cloudflare, alidns, exec/manual with DNSHookArgv)".to_string()),
    }
}

pub async fn cleanup(cfg: &CertConfig, fqdn: &str, value: &str, token: Option<&str>) -> Result<(), String> {
    validate_dns01_fqdn(fqdn)?;
    validate_configured_hook(cfg)?;
    let provider = cfg.provider.trim().to_lowercase();
    match provider.as_str() {
        "exec" | "manual" | "hook" | "exec-hook" => {
            let hook = resolve_hook(cfg)?;
            run_hook(&hook, "cleanup", fqdn, value).await
        }
        "cloudflare" => cloudflare_cleanup(cfg, token).await,
        "alidns" | "aliyun" => alidns_cleanup(cfg, token).await,
        _ => Err("unsupported DNS provider".to_string()),
    }
}

/// Low-level hook executor. Deliberately does NOT interpret or join any of its inputs: every
/// element is an independent OS argv entry for a directly spawned program. Public callers
/// validate the FQDN/token shape before reaching this function; keeping this primitive free of
/// string formatting makes shell injection impossible even for arbitrary literal arguments.
async fn run_hook(hook: &HookCommand, action: &str, fqdn: &str, value: &str) -> Result<(), String> {
    let status = tokio::process::Command::new(&hook.program)
        .args(&hook.fixed_args)
        .arg(action)
        .arg(fqdn)
        .arg(value)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(|e| format!("DNS hook could not be started ({})", io_error_category(&e)))?;
    if !status.success() {
        return match status.code() {
            Some(code) => Err(format!("DNS hook '{}' exited unsuccessfully (exit code {})", action, code)),
            None => Err(format!("DNS hook '{}' terminated abnormally without an exit code", action)),
        };
    }
    Ok(())
}

fn is_safe_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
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
            .map_err(|_| "cloudflare zones request failed (transport error)".to_string())?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("cloudflare zones request failed (HTTP {})", status));
        }
        let v: Value = resp
            .json()
            .await
            .map_err(|_| "cloudflare zones response was not valid JSON".to_string())?;
        if v.get("success").and_then(|s| s.as_bool()) == Some(true) {
            if let Some(zone) = v.get("result").and_then(|r| r.as_array()).and_then(|a| a.first()) {
                if let Some(id) = zone.get("id").and_then(|i| i.as_str()) {
                    if !is_safe_provider_id(id) {
                        return Err("cloudflare zones response contained an invalid zone identifier".to_string());
                    }
                    return Ok((id.to_string(), candidate));
                }
            }
        }
    }
    Err("cloudflare: no hosted zone found for the requested domain".to_string())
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
        .map_err(|_| "cloudflare create record request failed (transport error)".to_string())?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("cloudflare create record failed (HTTP {})", status));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|_| "cloudflare create record response was not valid JSON".to_string())?;
    if v.get("success").and_then(|s| s.as_bool()) != Some(true) {
        return Err("cloudflare create record was rejected by the provider".to_string());
    }
    let record_id = v
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|i| i.as_str())
        .ok_or_else(|| "cloudflare create record returned no record identifier".to_string())?;
    if !is_safe_provider_id(record_id) {
        return Err("cloudflare create record returned an invalid record identifier".to_string());
    }
    Ok(format!("{}|{}", zone_id, record_id))
}

async fn cloudflare_cleanup(cfg: &CertConfig, token: Option<&str>) -> Result<(), String> {
    let Some(token) = token else { return Ok(()) };
    let (zone_id, record_id) = token.split_once('|').ok_or_else(|| "invalid cloudflare cleanup token".to_string())?;
    if !is_safe_provider_id(zone_id) || !is_safe_provider_id(record_id) {
        return Err("invalid cloudflare cleanup token".to_string());
    }
    let api_token = lookup_env(cfg, &["CLOUDFLARE_DNS_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"])
        .ok_or_else(|| "cloudflare DNS provider requires CLOUDFLARE_DNS_API_TOKEN".to_string())?;
    let client = http_client()?;
    let resp = client
        .delete(format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}", zone_id, record_id))
        .bearer_auth(&api_token)
        .send()
        .await
        .map_err(|_| "cloudflare delete record request failed (transport error)".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("cloudflare delete record failed (HTTP {})", resp.status().as_u16()));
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
    // The signed URL contains the access key id and request signature. Never render transport
    // errors or response text: they can embed the URL/body/credentials.
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|_| format!("alidns {} request failed (transport error)", action))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("alidns {} request failed (HTTP {})", action, status));
    }
    let text = resp
        .text()
        .await
        .map_err(|_| format!("alidns {} response read failed", action))?;
    let v: Value = serde_json::from_str(&text).map_err(|_| format!("alidns {} returned a non-JSON response", action))?;
    if let Some(code) = v.get("Code").and_then(|c| c.as_str()) {
        if !code.is_empty() {
            return Err(format!("alidns {} was rejected by the provider (HTTP {})", action, status));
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
    let zone = zone.ok_or_else(|| "alidns: no hosted zone found for the requested domain".to_string())?;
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
        .ok_or_else(|| "alidns AddDomainRecord returned no record identifier".to_string())?
        .to_string();
    if !is_safe_provider_id(&record_id) {
        return Err("alidns AddDomainRecord returned an invalid record identifier".to_string());
    }
    Ok(record_id)
}

async fn alidns_cleanup(cfg: &CertConfig, token: Option<&str>) -> Result<(), String> {
    let Some(record_id) = token else { return Ok(()) };
    if !is_safe_provider_id(record_id) {
        return Err("invalid alidns cleanup token".to_string());
    }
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

    use super::test_support::{helper, lock_clean_hook_env, read_invocations, unique_dir};
    use std::path::Path;

    fn argv_cfg(record: &Path, exit_spec: &str, noise: &str, fixed: &[&str]) -> CertConfig {
        let mut cfg = CertConfig::default();
        cfg.provider = "exec".into();
        let mut argv = vec![
            helper().display().to_string(),
            "--p116-record".to_string(),
            record.display().to_string(),
            exit_spec.to_string(),
            noise.to_string(),
        ];
        argv.extend(fixed.iter().map(|s| s.to_string()));
        cfg.dns_hook_argv = argv;
        cfg
    }

    fn legacy_cfg(hook: &str) -> CertConfig {
        let mut cfg = CertConfig::default();
        cfg.provider = "exec".into();
        cfg.dns_env.insert("DNS_HOOK".into(), hook.into());
        cfg
    }

    fn clear_legacy_helper_env() {
        std::env::remove_var("P116_HOOK_RECORD");
        std::env::remove_var("P116_HOOK_NOISE");
        std::env::remove_var("P116_HOOK_EXIT");
    }

    #[tokio::test]
    async fn new_argv_boundary_values_are_literal_and_byte_exact_for_present_and_cleanup() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("new-argv-boundary");
        let record = dir.join("record.hex");
        let marker = dir.join("p116-marker.txt");
        let fixed = vec![
            "plain".to_string(),
            "with spaces".to_string(),
            "double\"quote".to_string(),
            "single'quote".to_string(),
            "semi;colon".to_string(),
            "$(echo P116_SHOULD_NOT_RUN)".to_string(),
            "`echo P116_SHOULD_NOT_RUN`".to_string(),
            "%PATH%".to_string(),
            "line1\nline2\r\nline3".to_string(),
            "amp&pipe|redirect>file<input<caret^bang!".to_string(),
            "paren(echo P116)>group".to_string(),
            "tab\tseparated".to_string(),
            "trailing space ".to_string(),
            " leading space".to_string(),
            "equals=value".to_string(),
            "unicode-安全-🙂".to_string(),
            String::new(),
        ];
        let fixed_refs: Vec<&str> = fixed.iter().map(|s| s.as_str()).collect();
        let cfg = argv_cfg(&record, "0", "P116_STDOUT_STDERR_NOISE_CANARY_2d9f", &fixed_refs);
        let fqdn = "_acme-challenge.boundary.example.com";
        let value = format!(
            "txt value spaces; $(echo P116_VALUE_INJECTED> {}) `echo P116_VALUE_INJECTED` %PATH% \"double\" 'single'; & | > < ^ !\nsecond line",
            marker.display()
        );
        assert_eq!(
            present(&cfg, fqdn, &value).await.unwrap(),
            None,
            "present must succeed without a shell"
        );
        assert_eq!(cleanup(&cfg, fqdn, &value, None).await.unwrap(), ());
        let invocations = read_invocations(&record);
        assert_eq!(invocations.len(), 2, "exactly present + cleanup invoked the helper");
        let mut prefix = vec![
            "--p116-record".to_string(),
            record.display().to_string(),
            "0".to_string(),
            "P116_STDOUT_STDERR_NOISE_CANARY_2d9f".to_string(),
        ];
        prefix.extend(fixed.iter().cloned());
        let mut expected_present = prefix.clone();
        expected_present.extend(["present".to_string(), fqdn.to_string(), value.clone()]);
        let mut expected_cleanup = prefix;
        expected_cleanup.extend(["cleanup".to_string(), fqdn.to_string(), value.clone()]);
        assert_eq!(invocations[0], expected_present, "argv must be byte-exact for present");
        assert_eq!(invocations[1], expected_cleanup, "argv must be byte-exact for cleanup");
        assert!(invocations[0][invocations[0].len() - 1].contains("$(echo P116_VALUE_INJECTED"));
        assert!(invocations[0][invocations[0].len() - 1].contains("`echo P116_VALUE_INJECTED`"));
        assert!(!marker.exists(), "no shell command may execute from fixed args or TXT value");
    }

    #[tokio::test]
    async fn low_level_run_hook_keeps_hostile_dynamic_arguments_as_one_argv_each() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("run-hook-literal");
        let record = dir.join("record.hex");
        let marker = dir.join("p116-marker.txt");
        let hook = HookCommand {
            program: helper().display().to_string(),
            fixed_args: vec![
                "--p116-record".into(),
                record.display().to_string(),
                "0".into(),
                "noise".into(),
                "fixed;$(echo no)>x".into(),
            ],
        };
        let hostile_fqdn = format!("_acme-challenge.bad & echo P116_FQDN>{} & rem", marker.display());
        let hostile_value = format!("v;$(echo P116_VALUE> {})&`echo no`%PATH%\nnext", marker.display());
        run_hook(&hook, "present", &hostile_fqdn, &hostile_value).await.unwrap();
        let invocations = read_invocations(&record);
        assert_eq!(invocations.len(), 1);
        let got = &invocations[0];
        assert_eq!(got.len(), 8);
        assert_eq!(got[4], "fixed;$(echo no)>x");
        assert_eq!(got[5], "present");
        assert_eq!(got[6], hostile_fqdn);
        assert_eq!(got[7], hostile_value);
        assert!(!marker.exists(), "literal shell metacharacters must never be interpreted");
    }

    #[tokio::test]
    async fn new_argv_program_path_with_spaces_is_supported() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("program-with-spaces");
        let spaced_dir = dir.join("dir with spaces");
        std::fs::create_dir_all(&spaced_dir).unwrap();
        let exe_name = if cfg!(windows) { "p116 hook helper.exe" } else { "p116 hook helper" };
        let spaced_program = spaced_dir.join(exe_name);
        std::fs::copy(helper(), &spaced_program).unwrap();
        let record = dir.join("record.hex");
        let mut cfg = CertConfig::default();
        cfg.provider = "exec".into();
        cfg.dns_hook_argv = vec![
            spaced_program.display().to_string(),
            "--p116-record".into(),
            record.display().to_string(),
            "0".into(),
            "noise".into(),
            "fixed with spaces".into(),
        ];
        assert!(present(&cfg, "_acme-challenge.spaces.example.com", "token-value").await.is_ok());
        let got = &read_invocations(&record)[0];
        assert_eq!(got[0], "--p116-record");
        assert_eq!(got[4], "fixed with spaces");
        assert_eq!(got[5], "present");
        assert_eq!(got[6], "_acme-challenge.spaces.example.com");
        assert_eq!(got[7], "token-value");
    }

    #[tokio::test]
    async fn legacy_safe_single_executable_is_direct_argv_and_preserves_present_cleanup() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("legacy-safe");
        let record = dir.join("record.hex");
        let marker = dir.join("p116-marker.txt");
        let hook = helper().display().to_string();
        assert!(validate_hook_program(&hook, true).is_ok(), "absolute helper path is a safe legacy hook");
        std::env::set_var("P116_HOOK_RECORD", &record);
        std::env::set_var("P116_HOOK_NOISE", "P116_LEGACY_STDOUT_STDERR_NOISE");
        std::env::set_var("P116_HOOK_EXIT", "0");
        let cfg = legacy_cfg(&hook);
        let fqdn = "_acme-challenge.legacy.example.com";
        let value = format!("legacy literal; $(echo P116> {}) `echo no` %PATH% & |\nnext", marker.display());
        let present_result = present(&cfg, fqdn, &value).await;
        let cleanup_result = cleanup(&cfg, fqdn, &value, None).await;
        clear_legacy_helper_env();
        assert_eq!(present_result.unwrap(), None);
        assert_eq!(cleanup_result.unwrap(), ());
        let invocations = read_invocations(&record);
        assert_eq!(invocations.len(), 2);
        assert_eq!(invocations[0], vec!["present".to_string(), fqdn.to_string(), value.clone()]);
        assert_eq!(invocations[1], vec!["cleanup".to_string(), fqdn.to_string(), value.clone()]);
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn unsafe_legacy_dns_hook_fails_closed_with_safe_migration_error() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("legacy-unsafe");
        let spy_record = dir.join("spy.hex");
        let marker = dir.join("p116-legacy-marker.txt");
        std::env::set_var("P116_HOOK_RECORD", &spy_record);
        let helper_path = helper().display().to_string();
        let cases = vec![
            format!("{} --flag", helper_path),
            format!("{} & echo P116_LEGACY_RED> {} & rem", helper_path, marker.display()),
            format!("{} | echo P116_LEGACY", helper_path),
            format!("{} ; echo P116_LEGACY", helper_path),
            format!("{} && echo P116_LEGACY", helper_path),
            format!("\"{}\"", helper_path),
            format!("'{}'", helper_path),
            format!("{} $(echo P116_LEGACY)", helper_path),
            format!("{} `echo P116_LEGACY`", helper_path),
            format!("{} %PATH%", helper_path),
            format!("{}>{}", helper_path, marker.display()),
            format!("{}<input", helper_path),
            format!("{}^caret", helper_path),
            format!("{}!bang", helper_path),
            format!("{}*", helper_path),
            format!("{}?", helper_path),
            format!("{}\n", helper_path),
            format!("{}\r\n", helper_path),
            format!("{}\t", helper_path),
            format!("{}\0", helper_path),
            format!("{}.cmd", helper_path),
            format!("{}.bat", helper_path),
            format!("{}.ps1", helper_path),
            "cmd".to_string(),
            "cmd.exe".to_string(),
            "sh".to_string(),
            "bash".to_string(),
            "powershell".to_string(),
            "powershell.exe".to_string(),
            "pwsh.exe".to_string(),
            "python".to_string(),
            "python3".to_string(),
            "python.exe".to_string(),
            "py".to_string(),
            "node".to_string(),
            "nodejs".to_string(),
            "bun".to_string(),
            "deno".to_string(),
            "perl".to_string(),
            "ruby".to_string(),
            "php".to_string(),
            "lua".to_string(),
            "tclsh".to_string(),
            "osascript".to_string(),
            "java".to_string(),
            "jshell".to_string(),
            "python.exe:stream".to_string(),
            "C:\\Python312\\python.exe:stream".to_string(),
            "C:python.exe".to_string(),
            "C:\\Windows\\System32\\cmd.exe".to_string(),
            "/bin/sh".to_string(),
            ".\\p116-hook.exe".to_string(),
            "./p116-hook".to_string(),
            "tools/p116-hook.exe".to_string(),
            "  ".to_string(),
            "env sh -c echo".to_string(),
        ];
        for (i, bad) in cases.iter().enumerate() {
            let cfg = legacy_cfg(bad);
            let r = present(&cfg, "_acme-challenge.legacy-unsafe.example.com", "synthetic-token").await;
            let err = r.expect_err(&format!("legacy DNS_HOOK case {} must fail closed", i));
            assert!(
                err.contains("DNSHookArgv"),
                "migration error for case {} must point at DNSHookArgv: {}",
                i,
                err
            );
            assert!(!err.contains(&helper_path), "error must not echo hook path/argv: {}", err);
            assert!(!err.contains("P116_LEGACY"), "error must not echo command text: {}", err);
            assert!(!err.contains(marker.to_string_lossy().as_ref()), "error must not echo marker path: {}", err);
        }
        clear_legacy_helper_env();
        assert!(!marker.exists(), "no shell fragment from legacy DNS_HOOK was interpreted");
        assert!(read_invocations(&spy_record).is_empty(), "unsafe legacy hook or interpreter was never spawned");
    }

    #[tokio::test]
    async fn new_argv_and_legacy_together_are_rejected_as_ambiguous() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("ambiguous");
        let record = dir.join("record.hex");
        let cfg = argv_cfg(&record, "0", "noise", &[]);
        let legacy = legacy_cfg(&helper().display().to_string());
        let mut both = cfg.clone();
        both.dns_env = legacy.dns_env.clone();
        let err = present(&both, "_acme-challenge.ambiguous.example.com", "token").await.unwrap_err();
        assert!(err.contains("ambiguous"), "expected ambiguous-config error, got {}", err);
        assert!(err.contains("DNSHookArgv"));
        assert!(!err.contains(&helper().display().to_string()), "error must not echo program path");
        assert!(read_invocations(&record).is_empty(), "ambiguous config must not spawn typed argv hook");
        // Legacy present only in the process environment is equally ambiguous.
        std::env::set_var("DNS_HOOK", helper().display().to_string());
        let err = present(&cfg, "_acme-challenge.ambiguous.example.com", "token").await.unwrap_err();
        std::env::remove_var("DNS_HOOK");
        assert!(err.contains("ambiguous"), "process-env legacy + typed argv must be ambiguous, got {}", err);
        assert!(read_invocations(&record).is_empty());
        // cleanup has the same fail-closed resolution.
        let err = cleanup(&both, "_acme-challenge.ambiguous.example.com", "token", None).await.unwrap_err();
        assert!(err.contains("ambiguous"));
        assert!(read_invocations(&record).is_empty());
        // Empty/absent legacy is not "present": typed argv works.
        let mut only_empty_legacy = cfg.clone();
        only_empty_legacy.dns_env.insert("DNS_HOOK".into(), String::new());
        present(&only_empty_legacy, "_acme-challenge.ambiguous.example.com", "token").await.unwrap();
        assert_eq!(read_invocations(&record).len(), 1);
    }

    #[tokio::test]
    async fn invalid_typed_argv_fails_closed_before_spawn() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("argv-invalid");
        let record = dir.join("record.hex");
        let valid_helper = helper().display().to_string();
        let cases: Vec<Vec<String>> = vec![
            vec![],
            vec![String::new()],
            vec!["   ".to_string()],
            vec!["P116_PROGRAM_CANARY_relative.exe".to_string()],
            vec![".\\P116_PROGRAM_CANARY_relative.exe".to_string()],
            vec!["./P116_PROGRAM_CANARY_relative".to_string()],
            vec!["sub/dir/P116_PROGRAM_CANARY_relative.exe".to_string()],
            vec!["cmd".to_string(), "/C".to_string(), "echo P116".to_string()],
            vec!["cmd.exe".to_string(), "/C".to_string(), "echo P116".to_string()],
            vec!["C:\\Windows\\System32\\cmd.exe".to_string(), "/C".to_string()],
            vec!["sh".to_string(), "-c".to_string(), "echo P116".to_string()],
            vec!["bash".to_string(), "-c".to_string(), "echo P116".to_string()],
            vec!["/bin/bash".to_string(), "-c".to_string()],
            vec!["powershell.exe".to_string(), "-Command".to_string()],
            vec!["pwsh".to_string(), "-Command".to_string()],
            vec!["python".to_string(), "-c".to_string(), "print('P116')".to_string()],
            vec!["python3".to_string(), "-c".to_string(), "print('P116')".to_string()],
            vec!["python.exe".to_string(), "-c".to_string()],
            vec!["python3.12.exe".to_string(), "-c".to_string()],
            vec!["pythonw.exe".to_string()],
            vec!["python.exe:stream".to_string()],
            vec!["C:\\Windows\\System32\\python.exe:P116_PROGRAM_CANARY_stream".to_string()],
            vec!["py".to_string(), "-3".to_string(), "-c".to_string()],
            vec!["py.exe".to_string(), "-c".to_string()],
            vec!["node".to_string(), "-e".to_string(), "console.log('P116')".to_string()],
            vec!["nodejs".to_string(), "-e".to_string()],
            vec!["node20.exe".to_string(), "-e".to_string()],
            vec!["bun".to_string(), "-e".to_string()],
            vec!["deno".to_string(), "eval".to_string()],
            vec!["perl".to_string(), "-e".to_string()],
            vec!["ruby".to_string(), "-e".to_string()],
            vec!["php".to_string(), "-r".to_string()],
            vec!["lua".to_string(), "-e".to_string()],
            vec!["tclsh".to_string()],
            vec!["osascript".to_string(), "-e".to_string()],
            vec!["java".to_string(), "-version".to_string()],
            vec!["jshell".to_string()],
            vec![format!("{}.exe:stream", valid_helper)],
            vec!["PYTHON.EXE".to_string(), "-c".to_string()],
            vec!["python.exe.".to_string(), "-c".to_string()],
            vec!["python.exe ".to_string(), "-c".to_string()],
            vec![format!("{}.cmd", valid_helper)],
            vec![format!("{}.bat", valid_helper)],
            vec![format!("{}.ps1", valid_helper)],
            vec![format!("{}.vbs", valid_helper)],
            vec!["P116_PROGRAM_CANARY\n.exe".to_string()],
            vec!["P116_PROGRAM_CANARY\0.exe".to_string()],
            vec![valid_helper.clone(), "fixed-arg\0tail".to_string()],
        ];
        for (i, argv) in cases.into_iter().enumerate() {
            let mut cfg = CertConfig::default();
            cfg.provider = "exec".into();
            cfg.dns_hook_argv = argv;
            let r = present(&cfg, "_acme-challenge.invalid-argv.example.com", "token").await;
            let err = r.expect_err(&format!("invalid DNSHookArgv case {} must fail", i));
            assert!(!err.contains("P116_PROGRAM_CANARY"), "error must not echo program/path: {}", err);
            assert!(!err.contains("fixed-arg"), "error must not echo fixed argv: {}", err);
            assert!(!err.contains("C:\\dir"), "error must not echo argv: {}", err);
        }
        assert!(read_invocations(&record).is_empty());
    }

    #[tokio::test]
    async fn hook_nonzero_exit_errors_are_safe_and_never_include_output_argv_token_or_path() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("hook-exit-hygiene");
        let record = dir.join("record.hex");
        let noise = "P116_HOOK_STDOUT_STDERR_CANARY_91d0";
        let fixed_secret = "P116_FIXED_ARG_SECRET_4f8a;$(echo no)";
        let cfg_present = argv_cfg(&record, "7", noise, &[fixed_secret]);
        let fqdn = "_acme-challenge.exit-hygiene.example.com";
        let token = "P116_TXT_TOKEN_CANARY_ab12cd34ef56";
        let err = present(&cfg_present, fqdn, token).await.unwrap_err();
        assert!(err.contains("exit code 7"), "exit code is the only status detail: {}", err);
        for secret in [noise, fixed_secret, token, fqdn, "p116_hook_helper", "p116-test-tmp", "--p116-record"] {
            assert!(!err.contains(secret), "present error leaked {secret:?}: {err}");
        }
        let cfg_cleanup = argv_cfg(&record, "9", noise, &[fixed_secret]);
        let err = cleanup(&cfg_cleanup, fqdn, token, None).await.unwrap_err();
        assert!(err.contains("exit code 9"), "cleanup exit code reported: {}", err);
        for secret in [noise, fixed_secret, token, fqdn, "p116_hook_helper", "p116-test-tmp", "--p116-record"] {
            assert!(!err.contains(secret), "cleanup error leaked {secret:?}: {err}");
        }
        assert_eq!(read_invocations(&record).len(), 2, "nonzero hooks did run and were recorded");
    }

    #[tokio::test]
    async fn hook_spawn_failure_reports_only_safe_category() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("hook-missing");
        let missing = dir.join("P116_PROGRAM_PATH_CANARY_missing.exe");
        let mut cfg = CertConfig::default();
        cfg.provider = "exec".into();
        cfg.dns_hook_argv = vec![missing.display().to_string(), "P116_FIXED_ARG_SECRET".into()];
        let err = present(&cfg, "_acme-challenge.missing-hook.example.com", "P116_TXT_TOKEN_CANARY").await.unwrap_err();
        assert!(err.contains("not_found"), "spawn error must expose fixed category: {}", err);
        for secret in [
            "P116_PROGRAM_PATH_CANARY",
            "P116_FIXED_ARG_SECRET",
            "P116_TXT_TOKEN_CANARY",
            "missing-hook.example.com",
            "p116-test-tmp",
        ] {
            assert!(!err.contains(secret), "spawn error leaked {secret:?}: {err}");
        }
    }

    #[tokio::test]
    async fn public_present_and_cleanup_reject_invalid_fqdn_before_hook_or_network() {
        let _env = lock_clean_hook_env();
        let dir = unique_dir("public-fqdn-reject");
        let record = dir.join("record.hex");
        let marker = dir.join("p116-marker.txt");
        let cfg = argv_cfg(&record, "0", "noise", &[]);
        let invalid = vec![
            String::new(),
            "_acme-challenge.EXAMPLE.com".to_string(),
            "_acme-challenge.Example.com".to_string(),
            "_acme-challenge.example.com.".to_string(),
            "_ACME-CHALLENGE.example.com".to_string(),
            " _acme-challenge.example.com".to_string(),
            "_acme-challenge.example.com ".to_string(),
            "_acme-challenge.exa\tmple.com".to_string(),
            "_acme-challenge.exa\nmple.com".to_string(),
            "_acme-challenge.exa\0mple.com".to_string(),
            "_acme-challenge.example.com/x".to_string(),
            "_acme-challenge.example.com\\x".to_string(),
            "_acme-challenge.example.com%2f".to_string(),
            "_acme-challenge.example.com:443".to_string(),
            "_acme-challenge.example.com;echo".to_string(),
            format!("_acme-challenge.example.com & echo P116> {}", marker.display()),
            "_acme-challenge.example.com`echo`".to_string(),
            "_acme-challenge.example.com$(echo)".to_string(),
            "_acme-challenge.example.com%PATH%".to_string(),
            "_acme-challenge.example".to_string(),
            "_acme-challenge.localhost".to_string(),
            "_acme-challenge..example.com".to_string(),
            "_acme-challenge._srv.example.com".to_string(),
            "_acme-challenge.*.example.com".to_string(),
            "acme-challenge.example.com".to_string(),
            "_acme-challenge._acme-challenge.example.com".to_string(),
            "_acme-challenge.-bad.example.com".to_string(),
            "_acme-challenge.bad-.example.com".to_string(),
            format!("_acme-challenge.{}.com", "a".repeat(64)),
            format!("_acme-challenge.{}.example.com", "b".repeat(64)),
            format!("_acme-challenge.{}", vec!["a".repeat(63); 4].join(".")),
            "_acme-challenge.bücher.example".to_string(),
            "_acme-challenge.例子.测试".to_string(),
        ];
        for bad in &invalid {
            assert!(
                validate_dns01_fqdn(bad).is_err(),
                "DNS layer must reject invalid FQDN {:?}",
                bad
            );
            assert!(present(&cfg, bad, "token").await.is_err(), "present must reject {:?}", bad);
            assert!(cleanup(&cfg, bad, "token", None).await.is_err(), "cleanup must reject {:?}", bad);
        }
        assert!(
            read_invocations(&record).is_empty(),
            "no hook process may be spawned for an invalid FQDN"
        );
        assert!(!marker.exists());
        // Public cloudflare path also validates before provider HTTP can be attempted.
        let mut cf = CertConfig::default();
        cf.provider = "cloudflare".into();
        cf.dns_env.insert("CLOUDFLARE_DNS_API_TOKEN".into(), "P116_PROVIDER_TOKEN_CANARY".into());
        let err = present(&cf, "_acme-challenge.BAD.example.com", "token").await.unwrap_err();
        assert!(err.contains("uppercase"));
        assert!(!err.contains("P116_PROVIDER_TOKEN_CANARY"));
        // Malformed typed argv is rejected even if another provider was selected.
        cf.dns_hook_argv = vec!["cmd.exe".into(), "/C".into(), "echo".into()];
        let err = present(&cf, "_acme-challenge.good.example.com", "token").await.unwrap_err();
        assert!(err.contains("DNSHookArgv"), "malformed DNSHookArgv must be rejected before provider work: {}", err);
        assert!(!err.contains("P116_PROVIDER_TOKEN_CANARY"));
    }

    #[test]
    fn hook_program_shape_validation_accepts_only_dedicated_bare_or_absolute_executables() {
        assert!(validate_hook_program("p116-hook", false).is_ok());
        assert!(validate_hook_program("p116-hook.exe", false).is_ok());
        assert!(validate_hook_program("p116-hook", true).is_ok());
        let abs = helper().display().to_string();
        assert!(validate_hook_program(&abs, false).is_ok());
        assert!(validate_hook_program(&abs, true).is_ok());
        for bad in [
            "",
            "   ",
            "cmd",
            "cmd.exe",
            "sh",
            "bash.exe",
            "pwsh",
            "powershell.exe",
            "python",
            "python3",
            "python.exe",
            "python3.12.exe",
            "pythonw.exe",
            "py",
            "py.exe",
            "node",
            "nodejs",
            "node20.exe",
            "bun",
            "deno",
            "perl",
            "ruby",
            "php",
            "lua",
            "lua5.4",
            "tclsh",
            "osascript",
            "java",
            "jshell",
            "PYTHON.EXE",
            "python.exe.",
            "python.exe ",
            "python.exe:stream",
            "p116-hook.cmd",
            "p116-hook.bat",
            "p116-hook.ps1",
            "p116-hook.vbs",
        ] {
            assert!(validate_hook_program(bad, false).is_err(), "forbidden new-argv program {bad:?}");
        }
        // Alternate data streams / drive-relative colon spellings are rejected even on
        // absolute-looking paths.
        assert!(validate_hook_program("C:\\Windows\\System32\\cmd.exe:foo", false).is_err());
        assert!(validate_hook_program("C:\\hook\\p116-hook.exe:stream", false).is_err());
        assert!(validate_hook_program("C:p116-hook.exe", false).is_err());
        assert!(validate_hook_program("C:\\hook\\p116-hook.exe:stream", true).is_err());
        // Program path with spaces is valid for the typed argv form, never for legacy text.
        let spaced = if cfg!(windows) {
            "C:\\Program Files\\P116 Hook\\hook.exe"
        } else {
            "/opt/P116 Hook/hook"
        };
        assert!(validate_hook_program(spaced, false).is_ok());
        assert!(validate_hook_program(spaced, true).is_err());
        assert!(is_safe_provider_id("0123456789abcdefABCDEF-_"));
        for bad in ["", "..", "a/b", "a|b", "a b", "a?b", "a%00b"] {
            assert!(!is_safe_provider_id(bad));
        }
    }
}

/// Shared P1-16 unit-test support: a tiny harmless Rust helper compiled with `rustc` from the
/// test process. It appends hex-encoded argv blocks to a scratch record file, prints a
/// configurable synthetic noise canary to stdout/stderr and exits with a configurable code.
/// Nothing here exists in production builds (`cfg(test)` only).
#[cfg(test)]
pub(crate) mod test_support {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard, OnceLock};

    const HELPER_SRC: &str = r#"
use std::fs::OpenOptions;
use std::io::Write;
fn hex(s: &str) -> String {
    if s.is_empty() { return "-".to_string(); }
    let mut out = String::new();
    for b in s.as_bytes() { out.push_str(&format!("{:02x}", b)); }
    out
}
fn append_record(path: &str, args: &[String]) {
    let mut out = String::new();
    for a in args { out.push_str(&hex(a)); out.push('\n'); }
    out.push('\n');
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(out.as_bytes());
        let _ = f.flush();
    }
}
fn emit(noise: &str) {
    if !noise.is_empty() {
        println!("{}", noise);
        eprintln!("{}", noise);
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
    }
}
fn main() {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    if args.first().map(|s| s == "--p116-record").unwrap_or(false) && args.len() >= 4 {
        let path = args[1].clone();
        let spec = args[2].clone();
        let noise = args[3].clone();
        let action = args.get(args.len().saturating_sub(3)).cloned().unwrap_or_default();
        append_record(&path, &args);
        emit(&noise);
        let code: i32 = match spec.as_str() {
            "fail-present" if action == "present" => 7,
            "fail-cleanup" if action == "cleanup" => 9,
            "fail-all" => 5,
            other => other.parse().unwrap_or(0),
        };
        std::process::exit(code);
    }
    // Legacy DNS_HOOK cannot carry fixed arguments; tests configure its harmless behaviour via
    // inherited test-only environment variables.
    if let Ok(path) = std::env::var("P116_HOOK_RECORD") {
        if !path.is_empty() { append_record(&path, &args); }
    }
    emit(&std::env::var("P116_HOOK_NOISE").unwrap_or_default());
    let code: i32 = std::env::var("P116_HOOK_EXIT").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    std::process::exit(code);
}
"#;

    fn scratch_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("p116-test-tmp")
    }

    pub(crate) fn unique_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = scratch_root().join(format!("{}-{}-{}", tag, std::process::id(), n));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Compile once per test process; all spill files stay inside the scratch dir because the
    /// harness account may not be able to write the shared Windows TEMP directory.
    pub(crate) fn helper() -> &'static Path {
        static HELPER: OnceLock<PathBuf> = OnceLock::new();
        HELPER.get_or_init(|| {
            let dir = scratch_root().join("helper-build");
            std::fs::create_dir_all(&dir).unwrap();
            let src = dir.join("p116_hook_helper.rs");
            let exe = dir.join(if cfg!(windows) { "p116_hook_helper.exe" } else { "p116_hook_helper" });
            std::fs::write(&src, HELPER_SRC).unwrap();
            let out = std::process::Command::new("rustc")
                .arg("--edition=2021")
                .arg("-C")
                .arg("opt-level=0")
                .arg(&src)
                .arg("-o")
                .arg(&exe)
                .env("TMP", &dir)
                .env("TEMP", &dir)
                .env("TMPDIR", &dir)
                .output()
                .expect("rustc must be runnable from PATH to build the harmless P1-16 hook helper");
            assert!(
                out.status.success(),
                "P1-16 hook helper compile failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            exe
        })
    }

    fn decode_hex(line: &str) -> String {
        if line == "-" {
            return String::new();
        }
        assert_eq!(line.len() % 2, 0, "helper hex line must have even length");
        let bytes: Vec<u8> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).expect("valid hex from helper"))
            .collect();
        String::from_utf8(bytes).expect("helper argv is UTF-8")
    }

    /// Each invocation is a block of one-hex-encoded-argument-per-line terminated by a blank
    /// line. Returns all invocations in chronological append order.
    pub(crate) fn read_invocations(path: &Path) -> Vec<Vec<String>> {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        let mut invocations = Vec::new();
        let mut current = Vec::new();
        for line in text.lines() {
            if line.is_empty() {
                if !current.is_empty() {
                    invocations.push(std::mem::take(&mut current));
                }
            } else {
                current.push(decode_hex(line));
            }
        }
        if !current.is_empty() {
            invocations.push(current);
        }
        invocations
    }

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Serializes tests that affect or depend on the process-level legacy `DNS_HOOK` variable.
    /// Removes any ambient `DNS_HOOK` for the duration and restores it on drop.
    pub(crate) struct CleanHookEnv {
        _lock: MutexGuard<'static, ()>,
        previous: Option<OsString>,
    }

    impl Drop for CleanHookEnv {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(v) => std::env::set_var("DNS_HOOK", v),
                None => std::env::remove_var("DNS_HOOK"),
            }
        }
    }

    pub(crate) fn lock_clean_hook_env() -> CleanHookEnv {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let previous = std::env::var_os("DNS_HOOK");
        std::env::remove_var("DNS_HOOK");
        CleanHookEnv { _lock: lock, previous }
    }
}
