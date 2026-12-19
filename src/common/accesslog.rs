//! Xray access-log parsing and tailing.
//!
//! In the Go project the custom dispatcher calls in-process hooks for online-IP tracking,
//! audit rules. When supervising a stock `xray` binary we get the same facts from its access
//! log:
//!
//! `2026/12/15 15:04:05 from 1.2.3.4:54321 accepted tcp:example.com:443 [tag >> freedom] email: tag|u@x.com|42`

use std::path::PathBuf;
use std::fmt;
use std::time::{Duration, SystemTime};
use tokio::sync::{broadcast, watch};

#[derive(Clone)]
pub struct AccessEvent {
    pub ts: SystemTime,
    pub src_ip: String,
    pub src_port: Option<u16>,
    /// Full destination string as logged, e.g. `tcp:example.com:443`.
    pub dest: String,
    /// Destination host only, e.g. `example.com` (or `1.1.1.1`).
    pub dest_host: String,
    pub dest_port: Option<u16>,
    pub inbound_tag: String,
    pub outbound_tag: String,
    pub email: String,
    pub raw: String,
}

impl fmt::Debug for AccessEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // This event can originate from an old/legacy raw access line or a malformed line. Its email
        // and raw text are untrusted and may contain a proxy UUID/password; neither is ever emitted
        // through Debug. Callers may log only an identity already resolved against the current
        // in-memory bound-kernel registry (see limiter). Keep non-sensitive routing facts for tests.
        f.debug_struct("AccessEvent")
            .field("ts", &self.ts)
            .field("src_ip", &self.src_ip)
            .field("src_port", &self.src_port)
            .field("dest", &self.dest)
            .field("dest_host", &self.dest_host)
            .field("dest_port", &self.dest_port)
            .field("inbound_tag", &self.inbound_tag)
            .field("outbound_tag", &self.outbound_tag)
            .field("email", &"<redacted>")
            .field("raw", &"<redacted>")
            .finish()
    }
}

fn strip_proto_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("tcp:") {
        return rest;
    }
    if let Some(rest) = s.strip_prefix("udp:") {
        return rest;
    }
    s
}

/// Split `host:port`, `[v6]:port` or a bare host into `(host, port)`.
pub fn split_host_port(s: &str) -> (String, Option<u16>) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..].strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if let Ok(p) = port.parse::<u16>() {
            return (host.to_string(), Some(p));
        }
    }
    (s.to_string(), None)
}

fn split_detour(inner: &str) -> (String, String) {
    let inner = inner.trim();
    for sep in [" ==> ", " -> ", " >> "] {
        if let Some((a, b)) = inner.split_once(sep) {
            return (a.trim().to_string(), b.trim().to_string());
        }
    }
    (inner.to_string(), String::new())
}

/// Parse one access-log line. Returns `None` for non-"accepted" lines or malformed input.
pub fn parse_access_line(line: &str) -> Option<AccessEvent> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let accepted_idx = tokens.iter().position(|t| *t == "accepted")?;
    if accepted_idx == 0 || accepted_idx + 1 >= tokens.len() {
        return None;
    }

    // Source: the token right before "accepted" (may be prefixed with tcp:/udp:).
    let src_tok = strip_proto_prefix(tokens[accepted_idx - 1]);
    let (src_ip, src_port) = split_host_port(src_tok);

    // Destination: the token right after "accepted".
    let dest_tok = tokens[accepted_idx + 1];
    let dest_clean = strip_proto_prefix(dest_tok);
    let (dest_host, dest_port) = split_host_port(dest_clean);
    let proto = if dest_tok.starts_with("udp:") { "udp" } else { "tcp" };
    let dest = format!("{}:{}:{}", proto, dest_host, dest_port.unwrap_or(0));

    // Detour block `[inbound >> outbound]`
    let mut inbound_tag = String::new();
    let mut outbound_tag = String::new();
    if let Some(start) = tokens.iter().position(|t| t.starts_with('[')) {
        let mut inner = String::new();
        for t in &tokens[start..] {
            if !inner.is_empty() {
                inner.push(' ');
            }
            inner.push_str(t);
            if t.ends_with(']') {
                break;
            }
        }
        let inner = inner.trim_start_matches('[').trim_end_matches(']');
        let (a, b) = split_detour(inner);
        inbound_tag = a;
        outbound_tag = b;
    }

    // Email: everything after the `email:` token (the email itself has no whitespace).
    let mut email = String::new();
    if let Some(pos) = tokens.iter().position(|t| *t == "email:") {
        if pos + 1 < tokens.len() {
            email = tokens[pos + 1].to_string();
        }
    }

    if inbound_tag.is_empty() {
        return None;
    }

    Some(AccessEvent {
        ts: SystemTime::now(),
        src_ip,
        src_port,
        dest,
        dest_host,
        dest_port,
        inbound_tag,
        outbound_tag,
        email,
        raw: line.to_string(),
    })
}

/// Tail a file and broadcast parsed access events. Starts at the current end of file.
pub async fn run_tailer(path: PathBuf, tx: broadcast::Sender<AccessEvent>, mut shutdown: watch::Receiver<bool>) {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let mut pos: u64 = 0;
    let mut initialized = false;
    let mut pending = String::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let Ok(meta) = tokio::fs::metadata(&path).await else { continue };
                let len = meta.len();
                if !initialized {
                    pos = len;
                    initialized = true;
                    tracing::info!("Tailing access log {} from offset {}", path.display(), pos);
                    continue;
                }
                if len < pos {
                    // File was truncated or rotated.
                    pos = 0;
                    pending.clear();
                }
                if len <= pos {
                    continue;
                }
                let Ok(mut file) = tokio::fs::File::open(&path).await else { continue };
                if file.seek(std::io::SeekFrom::Start(pos)).await.is_err() {
                    continue;
                }
                let mut buf = Vec::new();
                if file.read_to_end(&mut buf).await.is_err() {
                    continue;
                }
                pos += buf.len() as u64;
                pending.push_str(&String::from_utf8_lossy(&buf));
                while let Some(idx) = pending.find('\n') {
                    let line: String = pending.drain(..=idx).collect();
                    if let Some(ev) = parse_access_line(&line) {
                        let _ = tx.send(ev);
                    }
                }
            }
        }
    }
    tracing::info!("Access log tailer stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_line() {
        let line = "2026/12/15 15:04:05 from 1.2.3.4:54321 accepted tcp:www.google.com:443 [V2ray_0.0.0.0_443 >> freedom] email: V2ray_0.0.0.0_443|user@x.com|42";
        let ev = parse_access_line(line).unwrap();
        assert_eq!(ev.src_ip, "1.2.3.4");
        assert_eq!(ev.src_port, Some(54321));
        assert_eq!(ev.dest_host, "www.google.com");
        assert_eq!(ev.dest_port, Some(443));
        assert_eq!(ev.dest, "tcp:www.google.com:443");
        assert_eq!(ev.inbound_tag, "V2ray_0.0.0.0_443");
        assert_eq!(ev.outbound_tag, "freedom");
        assert_eq!(ev.email, "V2ray_0.0.0.0_443|user@x.com|42");
    }

    #[test]
    fn parses_udp_and_route_arrows_and_ipv6() {
        let line = "2026/12/15 15:04:05 from tcp:[2001:db8::1]:1234 accepted udp:[2001:4860:4860::8888]:53 [tag_a -> direct] email: tag_a|a@b.c|7";
        let ev = parse_access_line(line).unwrap();
        assert_eq!(ev.src_ip, "2001:db8::1");
        assert_eq!(ev.src_port, Some(1234));
        assert_eq!(ev.dest_host, "2001:4860:4860::8888");
        assert_eq!(ev.dest_port, Some(53));
        assert_eq!(ev.dest, "udp:2001:4860:4860::8888:53");
        assert_eq!(ev.inbound_tag, "tag_a");
        assert_eq!(ev.outbound_tag, "direct");
        assert_eq!(ev.email, "tag_a|a@b.c|7");
    }

    #[test]
    fn parses_forced_detour_and_no_email() {
        let line = "2026/12/15 15:04:05 from 10.0.0.1:2222 accepted tcp:1.1.1.1:80 [in_a ==> out_b]";
        let ev = parse_access_line(line).unwrap();
        assert_eq!(ev.inbound_tag, "in_a");
        assert_eq!(ev.outbound_tag, "out_b");
        assert_eq!(ev.email, "");
    }

    #[test]
    fn ignores_rejected_or_garbage() {
        assert!(parse_access_line("2026/12/15 15:04:05 from 1.2.3.4:1 rejected  tcp:1.1.1.1:80").is_none());
        assert!(parse_access_line("hello world").is_none());
        assert!(parse_access_line("").is_none());
    }

    #[test]
    fn debug_redacts_legacy_raw_credentials_and_whole_raw_line() {
        let line = "2026/12/15 15:04:05 from 1.2.3.4:54321 accepted tcp:example.com:443 [tag >> direct] email: tag|5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15@v2board.user|42";
        let ev = parse_access_line(line).unwrap();
        // Parsing still retains the raw fields internally for membership checks/backward tests.
        assert!(ev.email.contains("5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15"));
        assert_eq!(ev.raw, line);
        let rendered = format!("{:?}", ev);
        assert!(!rendered.contains("5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15"));
        assert!(!rendered.contains("v2board.user"));
        assert!(!rendered.contains("accepted tcp:example.com"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("tag"));
    }
}
