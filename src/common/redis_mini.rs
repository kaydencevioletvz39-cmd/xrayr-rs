//! Tiny RESP2 Redis client (AUTH / SELECT / GET / SETEX) used by the global device limit cache.
//! Avoids a heavyweight Redis dependency; supports TCP and Unix sockets.

use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone)]
pub struct RedisConfig {
    pub network: String,
    pub addr: String,
    pub username: String,
    pub password: String,
    pub db: i64,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq)]
enum Resp {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<String>),
    Array(Vec<Resp>),
}

fn encode_args(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_line<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Result<String, String> {
    let mut line = String::new();
    let n = r.read_line(&mut line).await.map_err(|e| format!("redis read failed: {}", e))?;
    if n == 0 {
        return Err("redis connection closed".into());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

async fn read_reply<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Result<Resp, String> {
    let line = read_line(r).await?;
    let (prefix, rest) = line.split_at(1);
    match prefix {
        "+" => Ok(Resp::Simple(rest.to_string())),
        "-" => Ok(Resp::Error(rest.to_string())),
        ":" => Ok(Resp::Int(rest.parse::<i64>().map_err(|e| format!("redis bad int: {}", e))?)),
        "$" => {
            let len: i64 = rest.parse().map_err(|e| format!("redis bad bulk len: {}", e))?;
            if len < 0 {
                return Ok(Resp::Bulk(None));
            }
            let mut buf = vec![0u8; len as usize + 2];
            r.read_exact(&mut buf).await.map_err(|e| format!("redis read bulk failed: {}", e))?;
            buf.truncate(len as usize);
            Ok(Resp::Bulk(Some(String::from_utf8_lossy(&buf).to_string())))
        }
        "*" => {
            let count: i64 = rest.parse().map_err(|e| format!("redis bad array len: {}", e))?;
            let mut items = Vec::new();
            for _ in 0..count.max(0) {
                items.push(Box::pin(read_reply(r)).await?);
            }
            Ok(Resp::Array(items))
        }
        _ => Err(format!("redis unexpected reply: {}", line)),
    }
}

async fn roundtrip<R: AsyncBufReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    r: &mut R,
    w: &mut W,
    args: &[&str],
) -> Result<Resp, String> {
    w.write_all(&encode_args(args)).await.map_err(|e| format!("redis write failed: {}", e))?;
    w.flush().await.map_err(|e| format!("redis flush failed: {}", e))?;
    read_reply(r).await
}

async fn command_inner(cfg: &RedisConfig, args: &[&str]) -> Result<Resp, String> {
    if cfg.addr.is_empty() {
        return Err("redis addr is empty".into());
    }
    if cfg.network == "unix" {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(&cfg.addr)
                .await
                .map_err(|e| format!("redis unix connect {} failed: {}", cfg.addr, e))?;
            let (rd, wr) = stream.into_split();
            let mut r = BufReader::new(rd);
            let mut w = wr;
            let resp = run_session(&mut r, &mut w, cfg, args).await?;
            return Ok(resp);
        }
        #[cfg(not(unix))]
        {
            return Err("redis unix socket is not supported on this platform".into());
        }
    } else {
        let stream = tokio::net::TcpStream::connect(&cfg.addr)
            .await
            .map_err(|e| format!("redis connect {} failed: {}", cfg.addr, e))?;
        let (rd, wr) = stream.into_split();
        let mut r = BufReader::new(rd);
        let mut w = wr;
        let resp = run_session(&mut r, &mut w, cfg, args).await?;
        Ok(resp)
    }
}

async fn run_session<R, W>(r: &mut R, w: &mut W, cfg: &RedisConfig, args: &[&str]) -> Result<Resp, String>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    if !cfg.password.is_empty() {
        let reply = if cfg.username.is_empty() {
            roundtrip(r, w, &["AUTH", &cfg.password]).await?
        } else {
            roundtrip(r, w, &["AUTH", &cfg.username, &cfg.password]).await?
        };
        if let Resp::Error(e) = reply {
            return Err(format!("redis AUTH failed: {}", e));
        }
    }
    if cfg.db != 0 {
        let db = cfg.db.to_string();
        let reply = roundtrip(r, w, &["SELECT", &db]).await?;
        if let Resp::Error(e) = reply {
            return Err(format!("redis SELECT failed: {}", e));
        }
    }
    roundtrip(r, w, args).await
}

/// Execute a command against Redis with a timeout. Returns the reply flattened to a string.
pub async fn command(cfg: &RedisConfig, args: &[&str]) -> Result<Option<String>, String> {
    let fut = command_inner(cfg, args);
    let resp = tokio::time::timeout(cfg.timeout, fut)
        .await
        .map_err(|_| "redis command timed out".to_string())??;
    Ok(match resp {
        Resp::Simple(s) => Some(s),
        Resp::Bulk(v) => v,
        Resp::Int(i) => Some(i.to_string()),
        Resp::Array(_) => None,
        Resp::Error(e) => return Err(format!("redis error: {}", e)),
    })
}

/// Simple unit tests for the RESP encoder/decoder (no server required).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_resp_array() {
        let enc = encode_args(&["SETEX", "k", "60", "v"]);
        assert_eq!(enc, b"*4\r\n$5\r\nSETEX\r\n$1\r\nk\r\n$2\r\n60\r\n$1\r\nv\r\n".to_vec());
    }

    #[tokio::test]
    async fn parses_bulk_reply() {
        let data: &[u8] = b"$5\r\nhello\r\n";
        let mut r = BufReader::new(data);
        assert_eq!(read_reply(&mut r).await.unwrap(), Resp::Bulk(Some("hello".into())));
    }

    #[tokio::test]
    async fn parses_nil_and_error() {
        let mut r = BufReader::new(&b"$-1\r\n"[..]);
        assert_eq!(read_reply(&mut r).await.unwrap(), Resp::Bulk(None));
        let mut r2 = BufReader::new(&b"-ERR nope\r\n"[..]);
        assert_eq!(read_reply(&mut r2).await.unwrap(), Resp::Error("ERR nope".into()));
    }
}
