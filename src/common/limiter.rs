//! Limiter: online-IP tracking, per-user/per-node device limits, global (Redis) device limits and
//! token-bucket speed limits. Port of `common/limiter/limiter.go`.
//!
//! With an external stock Xray-core binary there is no dispatcher hook to cut a connection in
//! place, so this module performs all bookkeeping (and exposes token buckets); rejection is
//! logged and reflected in `AccessDecision` while traffic shaping/blocking itself must be
//! enforced by the panel or kernel-level tooling (see README).

use crate::api::{OnlineUser, UserInfo};
use crate::common::accesslog::AccessEvent;
use crate::common::redis_mini::{self, RedisConfig};
use crate::config::GlobalDeviceLimitConfig;
use crate::xray::user::build_user_tag;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Stable, non-secret scope of one panel account/endpoint used by the global device limiter.
///
/// It deliberately excludes node identity (so nodes of the same panel share a bucket), API keys,
/// raw emails/UUIDs/passwords, userinfo, query strings and fragments. The readable endpoint is
/// normalized and only its SHA-256 digest is used in Redis keys. The version prefix is part of the
/// hash input so a future scope-definition change cannot silently alias an old bucket.
pub fn global_panel_scope(panel_type: &str, api_host: &str) -> String {
    // Same normalization contract as traffic target identity: drop fragment/query/userinfo, trim
    // trailing slashes and lower-case ASCII. Never retain any credential-looking component.
    let trimmed = api_host.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_fragment.split('?').next().unwrap_or(without_fragment);
    let without_userinfo = match without_query.find("://") {
        Some(pos) => {
            let authority_start = pos + 3;
            let after_scheme = &without_query[authority_start..];
            let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
            let (authority, rest) = after_scheme.split_at(authority_end);
            match authority.rfind('@') {
                Some(at) => format!("{}{}{}", &without_query[..authority_start], &authority[at + 1..], rest),
                None => without_query.to_string(),
            }
        }
        None => without_query.to_string(),
    };
    let normalized = without_userinfo.trim_end_matches('/').to_ascii_lowercase();
    let mut h = Sha256::new();
    h.update(b"xrayr-global-panel-scope-v1\0");
    h.update((panel_type.len() as u64).to_be_bytes());
    h.update(panel_type.as_bytes());
    h.update((normalized.len() as u64).to_be_bytes());
    h.update(normalized.as_bytes());
    hex::encode(h.finalize())
}

/// Redis key for a global device-limit bucket. v2 namespace is intentionally disjoint from the
/// legacy `device_limit|raw-email|uid` keys, which are never read or rewritten and simply expire.
fn global_limit_key(panel_scope: &str, uid: i64, device_limit: i64) -> String {
    format!("xrayr:global-device:v2:{}:{}:{}", device_limit, panel_scope, uid)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserLimit {
    pub uid: i64,
    pub speed_limit: u64,
    pub device_limit: i64,
}

/// Token bucket shaped like `golang.org/x/time/rate.Limiter` with burst == rate (bytes/second).
#[derive(Debug)]
pub struct TokenBucket {
    rate: AtomicU64,
    state: Mutex<BucketState>,
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate: u64) -> Self {
        Self {
            rate: AtomicU64::new(rate),
            state: Mutex::new(BucketState {
                tokens: rate as f64,
                last: Instant::now(),
            }),
        }
    }

    pub fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    pub fn set_rate(&self, rate: u64) {
        self.rate.store(rate, Ordering::Relaxed);
        let mut st = self.state.lock().unwrap();
        st.tokens = st.tokens.min(rate as f64);
        st.last = Instant::now();
    }

    pub fn try_consume(&self, bytes: u64) -> bool {
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        let rate = self.rate.load(Ordering::Relaxed) as f64;
        let elapsed = now.duration_since(st.last).as_secs_f64();
        st.tokens = (st.tokens + elapsed * rate).min(rate);
        st.last = now;
        if st.tokens >= bytes as f64 {
            st.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AccessDecision {
    pub rejected: bool,
    pub speed_limited: bool,
}

struct GlobalLimit {
    config: GlobalDeviceLimitConfig,
    local: Mutex<HashMap<String, (String, Instant)>>,
    expiry: Duration,
}

impl GlobalLimit {
    fn new(config: GlobalDeviceLimitConfig) -> Self {
        let expiry = Duration::from_secs(config.expiry.max(1));
        Self {
            config,
            local: Mutex::new(HashMap::new()),
            expiry,
        }
    }

    fn redis_config(&self) -> Option<RedisConfig> {
        if self.config.redis_addr.is_empty() {
            return None;
        }
        Some(RedisConfig {
            network: if self.config.redis_network.is_empty() {
                "tcp".into()
            } else {
                self.config.redis_network.clone()
            },
            addr: self.config.redis_addr.clone(),
            username: self.config.redis_username.clone(),
            password: self.config.redis_password.clone(),
            db: self.config.redis_db,
            timeout: Duration::from_secs(self.config.timeout.max(1)),
        })
    }

    async fn get(&self, key: &str) -> Option<String> {
        {
            let mut local = self.local.lock().unwrap();
            if let Some((v, at)) = local.get(key) {
                if at.elapsed() < self.expiry {
                    return Some(v.clone());
                }
                local.remove(key);
            }
        }
        let rc = self.redis_config()?;
        match redis_mini::command(&rc, &["GET", key]).await {
            Ok(Some(v)) => {
                self.local.lock().unwrap().insert(key.to_string(), (v.clone(), Instant::now()));
                Some(v)
            }
            Ok(None) => None,
            Err(e) => {
                tracing::error!("global device limit cache (redis) GET failed: {}", e);
                None
            }
        }
    }

    async fn set(&self, key: &str, value: &str) {
        self.local
            .lock()
            .unwrap()
            .insert(key.to_string(), (value.to_string(), Instant::now()));
        if let Some(rc) = self.redis_config() {
            let expiry = self.expiry.as_secs().max(1).to_string();
            if let Err(e) = redis_mini::command(&rc, &["SETEX", key, &expiry, value]).await {
                tracing::error!("global device limit cache (redis) SETEX failed: {}", e);
            }
        }
    }
}

struct OnlineEntry {
    uid: i64,
    last_seen: Instant,
}

pub struct InboundInfo {
    pub tag: String,
    /// Non-secret panel scope for the v2 global-limiter namespace (never the raw kernel email).
    panel_scope: String,
    pub node_speed_limit: u64,
    users: RwLock<HashMap<String, UserLimit>>,
    buckets: Mutex<HashMap<String, Arc<TokenBucket>>>,
    online_ips: Mutex<HashMap<String, HashMap<String, OnlineEntry>>>,
    global: Option<GlobalLimit>,
}

impl InboundInfo {
    fn evaluate_local(&self, email: &str, ip: &str, online_window: Duration) -> (Option<Arc<TokenBucket>>, bool, bool) {
        let (uid, user_limit, device_limit) = match self.users.read().unwrap().get(email) {
            Some(u) => (u.uid, u.speed_limit, u.device_limit),
            None => (0, 0, 0),
        };

        // Local device limit + online IP bookkeeping.
        {
            let mut online = self.online_ips.lock().unwrap();
            let ip_map = online.entry(email.to_string()).or_default();
            let now = Instant::now();
            ip_map.retain(|_, e| now.duration_since(e.last_seen) < online_window);
            if let Some(entry) = ip_map.get_mut(ip) {
                entry.last_seen = now;
                entry.uid = uid;
            } else {
                if device_limit > 0 && ip_map.len() as i64 >= device_limit {
                    return (None, false, true);
                }
                ip_map.insert(ip.to_string(), OnlineEntry { uid, last_seen: now });
            }
        }

        // Speed limit
        let limit = determine_rate(self.node_speed_limit, user_limit);
        if limit > 0 {
            let mut buckets = self.buckets.lock().unwrap();
            let bucket = buckets
                .entry(email.to_string())
                .or_insert_with(|| Arc::new(TokenBucket::new(limit)))
                .clone();
            (Some(bucket), true, false)
        } else {
            (None, false, false)
        }
    }

    async fn check_global_limit(&self, uid: i64, ip: &str, device_limit: i64) -> bool {
        let Some(global) = &self.global else { return false };
        if !global.config.enable {
            return false;
        }
        // P1-15 v2 namespace: panel account scope + numeric uid + effective device limit. Unlike
        // the legacy key built from raw kernel email, this contains no proxy credential, carries no
        // node id (so same-panel nodes share), and cannot collide with legacy buckets.
        let unique_key = global_limit_key(&self.panel_scope, uid, device_limit);
        let mut ip_map: HashMap<String, i64> = match global.get(&unique_key).await {
            Some(v) => serde_json::from_str(&v).unwrap_or_default(),
            None => {
                let mut m = HashMap::new();
                m.insert(ip.to_string(), uid);
                global.set(&unique_key, &serde_json::to_string(&m).unwrap_or_default()).await;
                return false;
            }
        };
        if ip_map.contains_key(ip) {
            return false;
        }
        if device_limit > 0 && ip_map.len() as i64 >= device_limit {
            return true;
        }
        ip_map.insert(ip.to_string(), uid);
        global.set(&unique_key, &serde_json::to_string(&ip_map).unwrap_or_default()).await;
        false
    }
}

pub struct Limiter {
    inbounds: RwLock<HashMap<String, Arc<InboundInfo>>>,
    online_window: Duration,
}

impl Default for Limiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(120))
    }
}

impl Limiter {
    pub fn new(online_window: Duration) -> Self {
        Self {
            inbounds: RwLock::new(HashMap::new()),
            online_window,
        }
    }

    pub fn add_inbound_limiter(
        &self,
        tag: &str,
        panel_scope: &str,
        node_speed_limit: u64,
        users: &[UserInfo],
        global_limit: &GlobalDeviceLimitConfig,
    ) -> Result<(), String> {
        let mut user_map = HashMap::new();
        for u in users {
            // Only a controller-bound keyed alias is accepted. An unbound user fails the whole
            // add without inserting a raw-email fallback.
            let key = build_user_tag(tag, u).map_err(|e| e.to_string())?;
            user_map.insert(
                key,
                UserLimit {
                    uid: u.uid,
                    speed_limit: u.speed_limit,
                    device_limit: u.device_limit,
                },
            );
        }
        let global = if global_limit.enable {
            Some(GlobalLimit::new(global_limit.clone()))
        } else {
            None
        };
        let info = Arc::new(InboundInfo {
            tag: tag.to_string(),
            panel_scope: panel_scope.to_string(),
            node_speed_limit,
            users: RwLock::new(user_map),
            buckets: Mutex::new(HashMap::new()),
            online_ips: Mutex::new(HashMap::new()),
            global,
        });
        self.inbounds.write().unwrap().insert(tag.to_string(), info);
        Ok(())
    }

    pub fn update_inbound_limiter(&self, tag: &str, updated: &[UserInfo]) -> Result<(), String> {
        let info = self
            .inbounds
            .read()
            .unwrap()
            .get(tag)
            .cloned()
            .ok_or_else(|| format!("no such inbound in limiter: {}", tag))?;
        let mut users = info.users.write().unwrap();
        let mut buckets = info.buckets.lock().unwrap();
        // Resolve every bound label before mutating so a bad entry never causes a partial update.
        let mut planned = Vec::with_capacity(updated.len());
        for u in updated {
            let key = build_user_tag(tag, u).map_err(|e| e.to_string())?;
            planned.push((key, u));
        }
        for (key, u) in planned {
            users.insert(
                key.clone(),
                UserLimit {
                    uid: u.uid,
                    speed_limit: u.speed_limit,
                    device_limit: u.device_limit,
                },
            );
            let limit = determine_rate(info.node_speed_limit, u.speed_limit);
            if limit > 0 {
                if let Some(bucket) = buckets.get(&key) {
                    bucket.set_rate(limit);
                }
            } else {
                buckets.remove(&key);
            }
        }
        Ok(())
    }

    pub fn delete_inbound_limiter(&self, tag: &str) {
        self.inbounds.write().unwrap().remove(tag);
    }

    /// Record an accepted connection and evaluate device/speed limits.
    pub async fn on_access(&self, event: &AccessEvent) -> AccessDecision {
        let info = self.inbounds.read().unwrap().get(&event.inbound_tag).cloned();
        let Some(info) = info else {
            return AccessDecision::default();
        };
        if event.email.is_empty() {
            return AccessDecision::default();
        }
        // Trust boundary: the access-log email is an untrusted string. Only an exact label bound in
        // this process's limiter registry (built from keyed aliases) may enter maps/buckets, be used
        // for attribution, or be logged. Old raw labels replayed after truncation/rotation and
        // malformed lines are ignored without echoing any part of the raw value.
        let (known_uid, known_device_limit) = match info.users.read().unwrap().get(&event.email) {
            Some(u) => (u.uid, u.device_limit),
            None => {
                tracing::debug!(inbound_tag = %event.inbound_tag, "ignoring access event with unrecognized kernel identity");
                return AccessDecision::default();
            }
        };
        let (bucket, speed_limited, reject) = info.evaluate_local(&event.email, &event.src_ip, self.online_window);
        if reject {
            tracing::warn!("Devices reach the limit: {} ({})", event.email, event.src_ip);
            return AccessDecision {
                rejected: true,
                speed_limited: false,
            };
        }
        if info.check_global_limit(known_uid, &event.src_ip, known_device_limit).await {
            tracing::warn!("Devices reach the global limit: {} ({})", event.email, event.src_ip);
            return AccessDecision {
                rejected: true,
                speed_limited: false,
            };
        }
        let _ = bucket;
        AccessDecision {
            rejected: false,
            speed_limited,
        }
    }

    /// Resolve an access-log email to a uid only if it is an exact, currently bound kernel label for
    /// this inbound. Used by the audit-rule path so raw/legacy strings never become attribution.
    pub fn resolve_bound_uid(&self, tag: &str, candidate: &str) -> Option<i64> {
        let info = self.inbounds.read().unwrap().get(tag).cloned()?;
        let uid = info.users.read().unwrap().get(candidate).map(|u| u.uid);
        uid
    }

    /// Snapshot online devices seen within the online window, pruning stale entries and buckets.
    pub fn get_online_device(&self, tag: &str) -> Result<Vec<OnlineUser>, String> {
        let info = self
            .inbounds
            .read()
            .unwrap()
            .get(tag)
            .cloned()
            .ok_or_else(|| format!("no such inbound in limiter: {}", tag))?;
        let now = Instant::now();
        let mut out = Vec::new();
        let mut online = info.online_ips.lock().unwrap();
        online.retain(|email, ip_map| {
            ip_map.retain(|ip, entry| {
                if now.duration_since(entry.last_seen) < self.online_window {
                    out.push(OnlineUser {
                        uid: entry.uid,
                        ip: ip.clone(),
                    });
                    true
                } else {
                    false
                }
            });
            if ip_map.is_empty() {
                false
            } else {
                // Touch key to keep clippy happy about email usage.
                let _ = email;
                true
            }
        });
        // Clear speed limiter buckets for users who are not online (mirrors Go).
        let mut buckets = info.buckets.lock().unwrap();
        buckets.retain(|email, _| online.contains_key(email));
        Ok(out)
    }

    /// Mirrors `GetUserBucket` (local part only; global limit is checked in `on_access`).
    pub fn get_user_bucket(&self, tag: &str, email: &str, ip: &str) -> (Option<Arc<TokenBucket>>, bool, bool) {
        let info = self.inbounds.read().unwrap().get(tag).cloned();
        match info {
            Some(info) => {
                if !info.users.read().unwrap().contains_key(email) {
                    return (None, false, false);
                }
                info.evaluate_local(email, ip, self.online_window)
            }
            None => {
                tracing::debug!("Get Inbound Limiter information failed");
                (None, false, false)
            }
        }
    }
}

/// Returns the minimum non-zero rate; mirrors `determineRate`.
pub fn determine_rate(node_limit: u64, user_limit: u64) -> u64 {
    if node_limit == 0 || user_limit == 0 {
        if node_limit > user_limit {
            node_limit
        } else if node_limit < user_limit {
            user_limit
        } else {
            0
        }
    } else if node_limit > user_limit {
        user_limit
    } else if node_limit < user_limit {
        node_limit
    } else {
        node_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::UserInfo;
    use crate::xray::user::bind_kernel_aliases;

    const TEST_KEY: &str = "9f4c2a7e1b8d6035c6a0e9f2d7b1438a5c2e6f019d4b7a3c8e1f5062b9d4a7c3";

    fn bound(mut users: Vec<UserInfo>) -> Vec<UserInfo> {
        bind_kernel_aliases("TestPanel", 1, TEST_KEY, &mut users).unwrap();
        users
    }

    #[test]
    fn determine_rate_semantics() {
        assert_eq!(determine_rate(0, 0), 0);
        assert_eq!(determine_rate(0, 100), 100);
        assert_eq!(determine_rate(100, 0), 100);
        assert_eq!(determine_rate(100, 200), 100);
        assert_eq!(determine_rate(200, 100), 100);
        assert_eq!(determine_rate(100, 100), 100);
    }

    #[test]
    fn token_bucket_consumes_and_refills() {
        let b = TokenBucket::new(1000);
        assert_eq!(b.rate(), 1000);
        assert!(b.try_consume(800));
        assert!(!b.try_consume(800)); // only 200 tokens left
        b.set_rate(5000);
        assert_eq!(b.rate(), 5000);
        // set_rate keeps existing tokens (capped at the new rate).
        assert!(b.try_consume(150));
        assert!(!b.try_consume(5000));
    }

    fn event(tag: &str, email: &str, ip: &str) -> AccessEvent {
        AccessEvent {
            ts: std::time::SystemTime::now(),
            src_ip: ip.into(),
            src_port: Some(1),
            dest: "tcp:a.com:443".into(),
            dest_host: "a.com".into(),
            dest_port: Some(443),
            inbound_tag: tag.into(),
            outbound_tag: "freedom".into(),
            email: email.into(),
            raw: String::new(),
        }
    }

    #[tokio::test]
    async fn device_limit_and_online_snapshot() {
        let limiter = Limiter::new(Duration::from_secs(60));
        let users = bound(vec![UserInfo {
            uid: 9,
            email: "u@x.com".into(),
            speed_limit: 0,
            device_limit: 2,
            ..Default::default()
        }]);
        limiter
            .add_inbound_limiter("tag", "scope-test", 0, &users, &GlobalDeviceLimitConfig::default())
            .unwrap();
        let key = build_user_tag("tag", &users[0]).unwrap();
        assert!(!key.contains("u@x.com"));

        let d1 = limiter.on_access(&event("tag", &key, "1.1.1.1")).await;
        assert!(!d1.rejected);
        let d2 = limiter.on_access(&event("tag", &key, "2.2.2.2")).await;
        assert!(!d2.rejected);
        // Third distinct device is rejected by the device limit.
        let d3 = limiter.on_access(&event("tag", &key, "3.3.3.3")).await;
        assert!(d3.rejected);
        // Existing device is still accepted.
        let d1b = limiter.on_access(&event("tag", &key, "1.1.1.1")).await;
        assert!(!d1b.rejected);

        let online = limiter.get_online_device("tag").unwrap();
        assert_eq!(online.len(), 2);
        assert!(online.iter().any(|u| u.ip == "1.1.1.1" && u.uid == 9));
        assert!(online.iter().any(|u| u.ip == "2.2.2.2" && u.uid == 9));
        assert!(limiter.get_online_device("missing").is_err());
    }

    #[tokio::test]
    async fn speed_limit_buckets_created_updated_removed() {
        let limiter = Limiter::new(Duration::from_secs(60));
        let users = bound(vec![UserInfo {
            uid: 1,
            email: "a@b.c".into(),
            speed_limit: 0,
            device_limit: 0,
            ..Default::default()
        }]);
        limiter
            .add_inbound_limiter("tag", "scope-test", 1000, &users, &GlobalDeviceLimitConfig::default())
            .unwrap();
        let key = build_user_tag("tag", &users[0]).unwrap();
        let (bucket, limited, rejected) = limiter.get_user_bucket("tag", &key, "1.1.1.1");
        assert!(limited && !rejected);
        assert_eq!(bucket.unwrap().rate(), 1000);

        // Update: user speed limit lowers the effective rate.
        let mut updated = users.clone();
        updated[0].speed_limit = 400;
        limiter.update_inbound_limiter("tag", &updated).unwrap();
        let (bucket, limited, _) = limiter.get_user_bucket("tag", &key, "1.1.1.1");
        assert!(limited);
        assert_eq!(bucket.unwrap().rate(), 400);

        // Setting both limits to zero removes the bucket.
        let users2 = bound(vec![UserInfo {
            uid: 2,
            email: "c@d.e".into(),
            ..Default::default()
        }]);
        limiter
            .add_inbound_limiter(
                "tag2",
                "scope-test",
                0,
                &users2,
                &GlobalDeviceLimitConfig::default(),
            )
            .unwrap();
        let key2 = build_user_tag("tag2", &users2[0]).unwrap();
        let (bucket, limited, _) = limiter.get_user_bucket("tag2", &key2, "1.1.1.1");
        assert!(!limited);
        assert!(bucket.is_none());
        limiter.delete_inbound_limiter("tag");
        assert!(limiter.get_online_device("tag").is_err());
    }

    #[tokio::test]
    async fn unbound_raw_and_legacy_identities_are_never_trusted_or_stored() {
        let limiter = Limiter::new(Duration::from_secs(60));
        // An unbound record is rejected before any map is populated; no raw-email fallback exists.
        let raw = UserInfo { uid: 9, email: "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15@v2board.user".into(), device_limit: 2, ..Default::default() };
        let err = limiter
            .add_inbound_limiter("tag", &global_panel_scope("TestPanel", "http://127.0.0.1:667"), 0, std::slice::from_ref(&raw), &GlobalDeviceLimitConfig::default())
            .unwrap_err();
        assert!(err.contains("kernel identity unavailable"));
        assert!(!err.contains("5f0e6a11") && !err.contains("v2board.user"));
        assert!(limiter.get_online_device("tag").is_err(), "failed add must not install a partial inbound");

        let users = bound(vec![UserInfo { uid: 9, email: raw.email.clone(), device_limit: 2, ..Default::default() }]);
        limiter
            .add_inbound_limiter("tag", &global_panel_scope("TestPanel", "http://127.0.0.1:667"), 0, &users, &GlobalDeviceLimitConfig::default())
            .unwrap();
        let bound_label = build_user_tag("tag", &users[0]).unwrap();
        // Legacy raw labels (even one ending in the right numeric uid) and arbitrary malformed text
        // are ignored: no online entry, no bucket, no attribution, no device-limit decision.
        for legacy in [format!("tag|{}|9", raw.email), format!("tag|p115-secret|9"), "tag||9".into(), "tag|not-a-label".into()] {
            let decision = limiter.on_access(&event("tag", &legacy, "192.0.2.1")).await;
            assert!(!decision.rejected && !decision.speed_limited);
            assert_eq!(limiter.resolve_bound_uid("tag", &legacy), None);
            let (_, limited, _) = limiter.get_user_bucket("tag", &legacy, "192.0.2.1");
            assert!(!limited);
        }
        assert!(limiter.get_online_device("tag").unwrap().is_empty(), "unknown identities must not populate online IP maps");
        // The exact controller-bound alias still resolves and is counted normally.
        let decision = limiter.on_access(&event("tag", &bound_label, "192.0.2.2")).await;
        assert!(!decision.rejected);
        assert_eq!(limiter.resolve_bound_uid("tag", &bound_label), Some(9));
        assert_eq!(limiter.get_online_device("tag").unwrap(), vec![crate::api::OnlineUser { uid: 9, ip: "192.0.2.2".into() }]);
    }

    #[test]
    fn global_limiter_v2_key_is_noncredential_scoped_and_node_independent() {
        let dotted = global_panel_scope("V2board", "HTTPS://user:RAW-EMAIL-SECRET@Panel.Example.test:8443/base/?token=RAW-API-KEY#frag");
        let clean = global_panel_scope("V2board", "https://panel.example.test:8443/base");
        assert_eq!(dotted, clean, "endpoint normalization drops userinfo/query/fragment and trailing slash");
        assert_eq!(dotted.len(), 64);
        assert!(dotted.bytes().all(|b| b.is_ascii_hexdigit()));
        for forbidden in ["RAW-EMAIL-SECRET", "RAW-API-KEY", "user", "token", "V2board"] {
            assert!(!dotted.contains(forbidden));
        }
        // Scope contains no node id: every node of the same panel account/endpoint shares buckets.
        assert_eq!(global_panel_scope("V2board", "https://panel.example.test:8443/base/"), dotted);
        assert_ne!(global_panel_scope("Xboard", "https://panel.example.test:8443/base"), dotted);
        assert_ne!(global_panel_scope("V2board", "https://other.example.test:8443/base"), dotted);

        let key = global_limit_key(&dotted, 7001, 3);
        assert_eq!(key, format!("xrayr:global-device:v2:3:{}:7001", dotted));
        assert!(key.starts_with("xrayr:global-device:v2:"));
        for forbidden in ["5f0e6a11", "v2board.user", "RAW-", "password", "uuid@"] {
            assert!(!key.contains(forbidden));
        }
        // Deliberately disjoint from the legacy raw-email-derived shape `3|email|uid`.
        assert_ne!(key, format!("3|{}|7001", "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15@v2board.user"));
        // Effective limit remains part of the namespace just like the legacy key.
        assert_ne!(global_limit_key(&dotted, 7001, 4), key);
    }
}
