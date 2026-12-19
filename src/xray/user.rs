//! User / account builders. Port of `service/controller/userbuilder.go`.

use super::proto::*;
use crate::api::{NodeInfo, UserInfo};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;

pub const SS2022_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Decoded protocol key sizes required by Shadowsocks-2022 (and by Xray v1.8.20's parser/service).
pub const SS2022_KEY_BYTES_AES_128: usize = 16;
pub const SS2022_KEY_BYTES_AES_256: usize = 32;
pub const SS2022_KEY_BYTES_CHACHA20: usize = 32;

/// Canonical SS2022 method spelling accepted by official Xray v1.8.20.
///
/// Official Xray accepts only the three lowercase, hyphenated names; it rejects raw mixed-case
/// spellings and has no aliases for them. Panels are less strict (and XrayR historically lowercased
/// the node method when generating the inbound), so XrayR normalizes ASCII case here and always
/// emits the returned canonical lowercase name. There are deliberately no other aliases.
/// `eq_ignore_ascii_case` is used instead of Unicode case folding so lookalike code points never
/// become a method name.
pub fn canonical_ss2022_method(method: &str) -> Option<&'static str> {
    SS2022_METHODS.iter().copied().find(|m| method.eq_ignore_ascii_case(m))
}

pub fn is_ss2022(method: &str) -> bool {
    canonical_ss2022_method(method).is_some()
}

/// Decoded PSK length in bytes for a canonical SS2022 method (ASCII case-insensitive input).
pub fn ss2022_key_len(method: &str) -> Option<usize> {
    match canonical_ss2022_method(method)? {
        "2022-blake3-aes-128-gcm" => Some(SS2022_KEY_BYTES_AES_128),
        "2022-blake3-aes-256-gcm" => Some(SS2022_KEY_BYTES_AES_256),
        "2022-blake3-chacha20-poly1305" => Some(SS2022_KEY_BYTES_CHACHA20),
        _ => None,
    }
}

/// Official Xray v1.8.20 only supports multi-user Shadowsocks-2022 for the two AES methods.
/// ChaCha20-Poly1305 works only as a single-user inbound (no `clients` array), which cannot carry
/// XrayR's dynamically reconciled user list. XrayR therefore rejects it rather than emitting a
/// configuration that fails at kernel startup or leaves users silently unable to authenticate.
pub fn ss2022_multi_user_supported(method: &str) -> bool {
    matches!(canonical_ss2022_method(method), Some("2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm"))
}

/// Safe Shadowsocks-2022 key/account rejection. Only a fixed category is carried; no key bytes,
/// prefixes, raw panel credential, method text or caller-supplied length is ever included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Error {
    MissingKey,
    NotCanonicalBase64,
    WrongKeyLength,
    PlaceholderKey,
    PanelCredentialNonAscii,
    PanelCredentialInvalid,
    PanelCredentialTooShort,
    UnknownMethod,
    MultiUserUnsupported,
}

impl Ss2022Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::MissingKey => "ss2022_key_missing",
            Self::NotCanonicalBase64 => "ss2022_key_not_canonical_base64",
            Self::WrongKeyLength => "ss2022_key_wrong_length",
            Self::PlaceholderKey => "ss2022_key_placeholder",
            Self::PanelCredentialNonAscii => "ss2022_panel_uuid_non_ascii",
            Self::PanelCredentialInvalid => "ss2022_panel_uuid_invalid",
            Self::PanelCredentialTooShort => "ss2022_panel_uuid_too_short",
            Self::UnknownMethod => "ss2022_unknown_method",
            Self::MultiUserUnsupported => "ss2022_chacha20_not_supported_for_multi_user_use_aes_128_or_256_gcm",
        }
    }

    /// Fixed, human-readable advice for generation preflight. Contains no interpolated input.
    pub fn guidance(self) -> &'static str {
        match self {
            Self::MissingKey => "SS2022 server/user key is missing",
            Self::NotCanonicalBase64 => "SS2022 key must be canonical padded standard base64 (RFC 4648) of the exact protocol key length",
            Self::WrongKeyLength => "SS2022 key decoded length does not match the selected method (AES-128 needs 16 bytes; AES-256 and ChaCha20 need 32)",
            Self::PlaceholderKey => "SS2022 key is an obvious placeholder/example or zero/repeated value; provision a random key of the exact protocol length",
            Self::PanelCredentialNonAscii => "V2board/Xboard raw user credential must be ASCII; multibyte UTF-8 cannot be byte-sliced into a protocol key",
            Self::PanelCredentialInvalid => "V2board/Xboard raw user credential contains whitespace/control/colon characters and is not a valid UUID-family credential",
            Self::PanelCredentialTooShort => "V2board/Xboard raw user credential is shorter than the method's user key length",
            Self::UnknownMethod => "unknown Shadowsocks-2022 method; only the three canonical 2022-blake3-* names are recognized",
            Self::MultiUserUnsupported => "official Xray v1.8.20 supports ChaCha20-Poly1305 SS2022 only single-user; XrayR multi-user nodes must use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm",
        }
    }
}

impl fmt::Display for Ss2022Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Ss2022Error {}

/// Obvious placeholder detection over the decoded protocol key bytes.
///
/// This is intentionally structural, not an entropy floor: real Xboard keys are base64 of the first
/// 16/32 ASCII characters of an MD5 hex digest or UUID, so they legitimately have much less entropy
/// than a random 32-byte PSK. Those real forms are printable ASCII hex/UUID prefixes with many
/// distinct bytes and no human placeholder marker, and must keep working. What is rejected is a
/// missing/zero/repeated/single-value key, a short periodic block, an obvious alphabet/keyboard
/// sequence, or an ASCII example containing a common placeholder word. Passing this gate is not a
/// proof of randomness: operators must provision keys with the protocol's random-key generator.
pub fn is_obvious_placeholder_ss2022_key(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.iter().all(|b| *b == bytes[0]) {
        return true;
    }
    let mut seen = [false; 256];
    for b in bytes {
        seen[*b as usize] = true;
    }
    if seen.iter().filter(|v| **v).count() < 4 {
        return true;
    }
    if is_periodic(bytes) {
        return true;
    }
    if bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        const PLACEHOLDER_MARKERS: &[&str] = &[
            "serverkey", "server_key", "server-key", "your-server", "your_server", "your-server-key",
            "your_key", "your-key", "userkey", "user_key", "user-key", "placeholder", "changeme",
            "change-me", "change_me", "replaceme", "replace-me", "replace_me", "example", "samplekey",
            "sample_key", "sample-key", "password", "passwd", "secretkey", "secret_key", "secret-key",
            "testkey", "test_key", "test-key", "xrayr", "dummy", "not-a-key", "notakey", "defaultkey",
            "default_key", "default-key",
        ];
        if PLACEHOLDER_MARKERS.iter().any(|marker| text.contains(marker)) {
            return true;
        }
        const TRIVIAL_PATTERNS: &[&str] = &[
            "0123456789abcdefghijklmnopqrstuvwxyz",
            "zyxwvutsrqponmlkjihgfedcba9876543210",
            "qwertyuiopasdfghjklzxcvbnm1234567890",
        ];
        if text.len() >= 8
            && text.bytes().all(|b| b.is_ascii_graphic())
            && TRIVIAL_PATTERNS.iter().any(|pattern| {
                let doubled = format!("{}{}", pattern, pattern);
                doubled.contains(&text)
            })
        {
            return true;
        }
    }
    false
}

/// Validate a protocol-level Shadowsocks-2022 PSK exactly as supplied by a non-V2board/Xboard panel
/// (or as Xboard's derived key after encoding).
///
/// Requirements: non-empty canonical padded standard base64 whose decoded bytes are exactly 16 for
/// AES-128-GCM or 32 for AES-256-GCM/ChaCha20-Poly1305, and not an obvious placeholder. The official
/// parser is more permissive in places (it ignores trailing CR/LF and accepts some over-long AES-128
/// values with different wire semantics), so XrayR deliberately validates the strict canonical form
/// and never pads, truncates or re-encodes a protocol key. The accepted string is returned unchanged.
pub fn validate_ss2022_protocol_key(key: &str, method: &str) -> Result<(), Ss2022Error> {
    let expected = ss2022_key_len(method).ok_or(Ss2022Error::UnknownMethod)?;
    if key.is_empty() {
        return Err(Ss2022Error::MissingKey);
    }
    if !key.is_ascii() {
        return Err(Ss2022Error::NotCanonicalBase64);
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(key.as_bytes()) else {
        return Err(Ss2022Error::NotCanonicalBase64);
    };
    if base64::engine::general_purpose::STANDARD.encode(&decoded) != key {
        // Rejects missing/extra padding, non-zero trailing bits, URL-safe alphabets and whitespace.
        return Err(Ss2022Error::NotCanonicalBase64);
    }
    if decoded.len() != expected {
        return Err(Ss2022Error::WrongKeyLength);
    }
    if is_obvious_placeholder_ss2022_key(&decoded) {
        return Err(Ss2022Error::PlaceholderKey);
    }
    Ok(())
}

/// Map a Shadowsocks cipher name to Xray's CipherType enum value.
pub fn cipher_from_string(c: &str) -> i32 {
    match c.to_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => CIPHER_AES_128_GCM,
        "aes-256-gcm" | "aead_aes_256_gcm" => CIPHER_AES_256_GCM,
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => CIPHER_CHACHA20_POLY1305,
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => CIPHER_XCHACHA20_POLY1305,
        "none" | "plain" => CIPHER_NONE,
        _ => CIPHER_UNKNOWN,
    }
}

/// Fixed error code for an unsupported Shadowsocks method name. Never includes the untrusted text.
/// A `2022-` prefix is classified as a malformed/unknown SS2022 family name rather than being
/// silently handed to the classic cipher path.
pub fn unsupported_shadowsocks_method_code(method: &str) -> &'static str {
    let looks_like_ss2022 = method.as_bytes().get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"2022-"));
    if looks_like_ss2022 {
        "ss2022_unknown_method"
    } else {
        "unsupported_shadowsocks_method"
    }
}

/// Minimum raw byte length of the existing per-node panel API key when it is also the P1-15
/// kernel-alias HMAC key. This is a floor, not a substitute for the operator's obligation to use a
/// panel-issued, randomly generated secret.
pub const KERNEL_ALIAS_KEY_MIN_BYTES: usize = 32;
/// Reject obviously pasted placeholder/human tokens even if a caller pads them to 32 bytes.
pub const KERNEL_ALIAS_KEY_MIN_DISTINCT_BYTES: usize = 8;
/// Minimum estimated Shannon entropy (bits) over the key bytes. A 32-character random hex token
/// is about 120-128 bits; repeated/sequential/degenerate tokens fall below this together with the
/// explicit checks below.
pub const KERNEL_ALIAS_KEY_MIN_ESTIMATED_BITS: f64 = 96.0;
const KERNEL_ALIAS_DOMAIN: &[u8] = b"xrayr/kernel-alias/hmac-sha256/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelAliasKeyRejection {
    Empty,
    KnownPlaceholder,
    SurroundingWhitespace,
    TooShort,
    LowVariety,
    LowEstimatedEntropy,
    RepeatedPattern,
    ApproximateRepetition,
    SensitiveDictionaryWord,
    TrivialSequence,
}

impl KernelAliasKeyRejection {
    pub fn code(self) -> &'static str {
        match self {
            Self::Empty => "key_empty",
            Self::KnownPlaceholder => "known_placeholder",
            Self::SurroundingWhitespace => "surrounding_whitespace",
            Self::TooShort => "key_too_short",
            Self::LowVariety => "low_byte_variety",
            Self::LowEstimatedEntropy => "low_estimated_entropy",
            Self::RepeatedPattern => "repeated_pattern",
            Self::ApproximateRepetition => "approx_repeated_block",
            Self::SensitiveDictionaryWord => "sensitive_dictionary_word",
            Self::TrivialSequence => "trivial_sequence",
        }
    }
}

/// Safe key-gate error. It deliberately carries only a fixed rejection category; it never includes
/// the key, a prefix, its raw length, or another caller-supplied value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelAliasKeyError {
    pub reason: KernelAliasKeyRejection,
}

impl KernelAliasKeyError {
    pub fn code(self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for KernelAliasKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unsafe panel API key for kernel alias derivation ({}); require a panel-issued high-entropy secret of at least {} bytes",
            self.reason.code(),
            KERNEL_ALIAS_KEY_MIN_BYTES
        )
    }
}

impl std::error::Error for KernelAliasKeyError {}

/// A validated, already-derived kernel pseudonym: 64 lowercase hex characters.
///
/// The inner value is private and there is no unchecked constructor, so production code cannot
/// mistake a raw panel email, UUID or password for a bound kernel alias. The only constructor is the
/// keyed derivation below (or the controller's binding pass over an authoritative user list).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KernelAlias(String);

impl KernelAlias {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KernelAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelAlias({})", self.0)
    }
}

impl fmt::Display for KernelAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelIdentityError {
    UnboundAlias,
}

impl fmt::Display for KernelIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnboundAlias => f.write_str("kernel identity unavailable: user has no bound kernel alias"),
        }
    }
}

impl std::error::Error for KernelIdentityError {}

fn is_periodic(bytes: &[u8]) -> bool {
    let len = bytes.len();
    for period in 1..len {
        if len % period == 0 && bytes.iter().enumerate().all(|(i, b)| *b == bytes[i % period]) {
            return true;
        }
    }
    false
}

fn is_trivial_sequence(lower: &str) -> bool {
    const FORWARD: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
    const REVERSE: &str = "zyxwvutsrqponmlkjihgfedcba9876543210";
    const KEYBOARD: &str = "qwertyuiopasdfghjklzxcvbnm1234567890";
    [FORWARD, REVERSE, KEYBOARD].iter().any(|pattern| {
        let doubled = format!("{}{}", pattern, pattern);
        doubled.contains(lower) && lower.chars().count() >= KERNEL_ALIAS_KEY_MIN_BYTES
    })
}

/// Reject near-periodic human phrases such as `passwordpasswordpasswordpassword12` or
/// `Admin2026Admin2026Admin2026Admin2026!`: a short block (<=16 bytes) repeated at least ~3 times,
/// tolerating a short suffix/prefix. Random panel secrets match a previous byte only ~1/256 of the
/// time, far below the 75% threshold. This is a heuristic, not a formal entropy proof.
fn has_short_repeated_block(bytes: &[u8]) -> bool {
    let len = bytes.len();
    for period in 1..=16usize.min(len / 2) {
        let comparisons = len - period;
        if comparisons < period * 2 {
            continue;
        }
        let matches = (period..len).filter(|i| bytes[*i] == bytes[*i - period]).count();
        if matches * 4 >= comparisons * 3 {
            return true;
        }
    }
    false
}

/// Documented hard gate for using an existing panel API key as the P1-15 HMAC key.
///
/// Rules (all evaluated on the raw key bytes actually used by HMAC, except where noted):
/// 1. the key must be non-empty and not a known example/default placeholder;
/// 2. it must not have leading/trailing whitespace (ambiguous secret input);
/// 3. at least 32 bytes long;
/// 4. at least 8 distinct byte values;
/// 5. estimated single-byte Shannon entropy at least 96 bits;
/// 6. not an exact or near repetition of a short (<=16 byte) block, tolerating a short suffix;
/// 7. not containing a common human password/admin/master/default dictionary word;
/// 8. not a trivial alphabet/numeric/keyboard sequence.
///
/// Passing this gate is necessary, not proof of cryptographic randomness. Operators must provision
/// each node key from the panel's random secret generator. There is deliberately no weak-key bypass.
pub fn validate_kernel_alias_key(key: &str) -> Result<(), KernelAliasKeyError> {
    let reject = |reason| Err(KernelAliasKeyError { reason });
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return reject(KernelAliasKeyRejection::Empty);
    }
    let trimmed = key.trim();
    if trimmed.len() != key.len() {
        return reject(KernelAliasKeyRejection::SurroundingWhitespace);
    }
    let lower = trimmed.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "123", "1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
        "password", "passwd", "secret", "token", "apikey", "api-key", "api_key", "changeme",
        "change-me", "change_me", "your-api-key", "your_api_key", "your-api-key-here",
        "your_api_key_here", "example", "example-key", "example_key", "test", "test-key",
        "test_key", "testkey", "test-only", "e2e-test-key", "s2-public-test", "development", "dev", "default", "xrayr", "xrayr-key",
        "placeholder", "replace-me", "replace_me", "null", "none", "undefined", "todo",
    ];
    if PLACEHOLDERS.contains(&lower.as_str())
        || lower.contains("your-api-key")
        || lower.contains("your_api_key")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("replace-me")
        || lower.contains("replace_me")
    {
        return reject(KernelAliasKeyRejection::KnownPlaceholder);
    }
    // A purely numeric string is an obvious PIN/example-like secret regardless of length.
    if bytes.iter().all(|b| b.is_ascii_digit()) {
        return reject(KernelAliasKeyRejection::KnownPlaceholder);
    }
    // Human passphrases with a year/suffix are not random secrets. Match common dictionary stems as
    // substrings (case-insensitive); these longer stems have negligible accidental occurrence in a
    // panel-issued random token.
    const SENSITIVE_STEMS: &[&str] = &[
        "password", "passwd", "passw0rd", "p@ssword", "administrator", "admin", "secret", "qwerty",
        "letmein", "welcome", "iloveyou", "monkey", "dragon", "master", "login", "abc123", "guest",
        "changeme", "placeholder", "replace-me", "replace_me", "your-api-key", "your_api_key",
        "default", "root123", "toor", "xrayr", "apikey", "api-key", "api_key", "token123",
    ];
    if SENSITIVE_STEMS.iter().any(|stem| lower.contains(stem)) {
        return reject(KernelAliasKeyRejection::SensitiveDictionaryWord);
    }
    if bytes.len() < KERNEL_ALIAS_KEY_MIN_BYTES {
        return reject(KernelAliasKeyRejection::TooShort);
    }
    if is_periodic(bytes) {
        return reject(KernelAliasKeyRejection::RepeatedPattern);
    }
    if has_short_repeated_block(bytes) {
        return reject(KernelAliasKeyRejection::ApproximateRepetition);
    }
    if is_trivial_sequence(&lower) {
        return reject(KernelAliasKeyRejection::TrivialSequence);
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[*b as usize] += 1;
    }
    let distinct = counts.iter().filter(|n| **n > 0).count();
    if distinct < KERNEL_ALIAS_KEY_MIN_DISTINCT_BYTES {
        return reject(KernelAliasKeyRejection::LowVariety);
    }
    let len = bytes.len() as f64;
    let mut entropy_bits = 0.0f64;
    for n in counts.iter().filter(|n| **n > 0) {
        let p = *n as f64 / len;
        entropy_bits -= p * p.log2();
    }
    let estimated_total_bits = entropy_bits * len;
    if !estimated_total_bits.is_finite() || estimated_total_bits < KERNEL_ALIAS_KEY_MIN_ESTIMATED_BITS {
        return reject(KernelAliasKeyRejection::LowEstimatedEntropy);
    }
    Ok(())
}

/// Derive the stable opaque kernel alias:
///
/// `HMAC-SHA256(key = raw ApiConfig.key bytes, "xrayr/kernel-alias/hmac-sha256/v1\0"
///  || u32_be(panel_type.len()) || panel_type || node_id_be || uid_be)` -> full 64 lowercase hex.
///
/// No raw email, UUID, password or other rotating proxy credential is an input. This is a pure
/// function of the already-required panel key plus stable node/user identity. The key is never
/// logged or included in an error.
pub fn derive_kernel_alias(key: &str, panel_type: &str, node_id: i64, uid: i64) -> Result<KernelAlias, KernelAliasKeyError> {
    validate_kernel_alias_key(key)?;
    let Ok(panel_len) = u32::try_from(panel_type.len()) else {
        // A panel type is a short built-in name; an impossible length is still a safe rejection.
        return Err(KernelAliasKeyError { reason: KernelAliasKeyRejection::KnownPlaceholder });
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(KERNEL_ALIAS_DOMAIN);
    mac.update(&panel_len.to_be_bytes());
    mac.update(panel_type.as_bytes());
    mac.update(&node_id.to_be_bytes());
    mac.update(&uid.to_be_bytes());
    Ok(KernelAlias(hex::encode(mac.finalize().into_bytes())))
}

/// Bind a freshly fetched authoritative panel user list to this controller's node scope.
///
/// This overwrites any prior alias and never reads email/uuid/passwd. It is called only on data
/// returned by the panel API client; raw/interior credentials remain untouched for authentication
/// and panel reporting. On an unsafe key nothing is bound and an error is returned.
pub fn bind_kernel_aliases(panel_type: &str, node_id: i64, key: &str, users: &mut [UserInfo]) -> Result<(), KernelAliasKeyError> {
    validate_kernel_alias_key(key)?;
    for user in users.iter_mut() {
        // Key validation already succeeded; recompute per uid with the same keyed PRF.
        user.kernel_alias = Some(derive_kernel_alias(key, panel_type, node_id, user.uid)?);
    }
    Ok(())
}

/// The kernel label is `inboundTag|bound_alias|uid`. There is intentionally no fallback to the raw
/// panel email when the alias is absent: an unbound user is an internal error, not a kernel user.
/// Non-kernel consumers (logs, limiter, rules, traffic) must use only this bound representation.
pub fn build_user_tag(tag: &str, user: &UserInfo) -> Result<String, KernelIdentityError> {
    let alias = user.kernel_alias.as_ref().ok_or(KernelIdentityError::UnboundAlias)?;
    Ok(format!("{}|{}|{}", tag, alias.as_str(), user.uid))
}

/// Produce the protocol user PSK for a Shadowsocks-2022 panel user, or a safe fixed-category error.
///
/// Method handling: the name is normalized ASCII-case-insensitively to its canonical lowercase
/// spelling and that canonical spelling selects the key size. It is never logged, and unknown or
/// SS2022-like-but-unsupported names are rejected. ChaCha20 is rejected because this builder feeds
/// XrayR's dynamic multi-user node, which official v1.8.20 cannot serve with ChaCha20.
///
/// Non-V2board/Xboard panels already supply the protocol PSK. It must be canonical standard base64
/// decoding to exactly 16 bytes (AES-128-GCM) or 32 bytes (AES-256-GCM); it is returned byte-for-byte
/// unchanged after validation. Invalid encodings, wrong lengths and obvious placeholders are errors;
/// a protocol key is never altered.
///
/// V2board/Xboard family: the panel's `uuid`/passwd field is a raw, plaintext UUID credential, not a
/// protocol PSK. Upstream Xboard constructs the client key as
/// `base64(substr($uuid, 0, N))` (`Helper::uuidToBase64`, N = 16 for AES-128 and 32 for AES-256) and
/// the client subscription password is `"{server_key}:{user_key}"`. XrayR must therefore derive the
/// same N *ASCII bytes* from the UUID and standard-base64 them. This is the explicit panel protocol
/// contract, not truncation of a protocol key into some other key: the panel's official client uses
/// exactly these first N bytes. To keep that derivation unambiguous and memory-safe, the raw
/// credential must be entirely printable ASCII (so bytes and characters coincide), at least N bytes
/// long, contain no colon/whitespace/control characters, and its selected prefix must not be an
/// obvious placeholder. Multibyte UTF-8, short credentials, control characters and weak prefixes are
/// rejected before any slicing. There is no fallback that treats the raw UUID as a protocol key.
pub fn check_shadowsocks_password(panel_type: &str, password: &str, method: &str) -> Result<String, Ss2022Error> {
    let canonical = canonical_ss2022_method(method).ok_or(Ss2022Error::UnknownMethod)?;
    if !ss2022_multi_user_supported(canonical) {
        return Err(Ss2022Error::MultiUserUnsupported);
    }
    let key_len = ss2022_key_len(canonical).ok_or(Ss2022Error::UnknownMethod)?;
    let panel_type = panel_type.to_ascii_lowercase();
    if panel_type.contains("v2board") || panel_type.contains("xboard") {
        let raw = password.as_bytes();
        if raw.is_empty() {
            return Err(Ss2022Error::MissingKey);
        }
        // UTF-8 multibyte input: byte offsets are not character boundaries. Never slice it.
        if !password.is_ascii() {
            return Err(Ss2022Error::PanelCredentialNonAscii);
        }
        if raw.iter().any(|b| !(0x21..=0x7e).contains(b) || *b == b':') {
            return Err(Ss2022Error::PanelCredentialInvalid);
        }
        if raw.len() < key_len {
            return Err(Ss2022Error::PanelCredentialTooShort);
        }
        // ASCII was checked first, so this is a byte prefix of a plaintext UUID credential exactly
        // as Xboard's own PHP `substr` defines it. It is not a slice of a protocol key or base64 text.
        let material = &raw[..key_len];
        if is_obvious_placeholder_ss2022_key(material) {
            return Err(Ss2022Error::PlaceholderKey);
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(material);
        // Defensive self-check: the derived value must itself be a canonical, exact-length protocol key.
        validate_ss2022_protocol_key(&encoded, canonical)?;
        return Ok(encoded);
    }
    validate_ss2022_protocol_key(password, canonical)?;
    Ok(password.to_string())
}

fn typed<T: prost::Message>(type_url: &str, msg: &T) -> TypedMessage {
    TypedMessage {
        r#type: type_url.to_string(),
        value: msg.encode_to_vec(),
    }
}

fn user_with_account(tag: &str, user: &UserInfo, account: TypedMessage) -> Result<User, KernelIdentityError> {
    Ok(User {
        level: 0,
        email: build_user_tag(tag, user)?,
        account: Some(account),
    })
}

fn build_vmess_user(tag: &str, user: &UserInfo) -> Result<User, KernelIdentityError> {
    let account = VmessAccount { id: user.uuid.clone() };
    user_with_account(tag, user, typed(TYPE_VMESS_ACCOUNT, &account))
}

fn build_vless_user(tag: &str, user: &UserInfo, node: &NodeInfo) -> Result<User, KernelIdentityError> {
    let account = VlessAccount {
        id: user.uuid.clone(),
        flow: node.vless_flow.clone(),
        encryption: String::new(),
    };
    user_with_account(tag, user, typed(TYPE_VLESS_ACCOUNT, &account))
}

fn build_trojan_user(tag: &str, user: &UserInfo) -> Result<User, KernelIdentityError> {
    let account = TrojanAccount {
        password: user.uuid.clone(),
    };
    user_with_account(tag, user, typed(TYPE_TROJAN_ACCOUNT, &account))
}

/// Build one Shadowsocks user or return a safe fixed reason. Errors contain no raw credential,
/// key material or untrusted method text and are never silently turned into "user absent".
fn build_ss_user(tag: &str, user: &UserInfo, method: &str, panel_type: &str) -> Result<User, String> {
    let e = build_user_tag(tag, user).map_err(|err| err.to_string())?;
    if is_ss2022(method) {
        let key = check_shadowsocks_password(panel_type, &user.passwd, method).map_err(|err| err.code().to_string())?;
        let account = Shadowsocks2022User { key, email: e.clone(), level: 0 };
        return Ok(User {
            level: 0,
            email: e,
            account: Some(typed(TYPE_SHADOWSOCKS_2022_USER, &account)),
        });
    }
    let cipher = cipher_from_string(method);
    if cipher == CIPHER_UNKNOWN {
        return Err(unsupported_shadowsocks_method_code(method).to_string());
    }
    let account = ShadowsocksAccount {
        password: user.passwd.clone(),
        cipher_type: cipher,
        iv_check: false,
    };
    Ok(user_with_account(tag, user, typed(TYPE_SHADOWSOCKS_ACCOUNT, &account)).map_err(|err| err.to_string())?)
}

/// Shadowsocks-Plugin per-user account builder. Like the node inbound's method, per-user method text
/// is normalized only for classification/validation; an SS2022 user must match the node's canonical
/// SS2022 method so the account key length and the generated inbound are never inconsistent.
fn build_ss_plugin_user(tag: &str, user: &UserInfo, panel_type: &str, node_method: &str) -> Result<User, String> {
    let e = build_user_tag(tag, user).map_err(|err| err.to_string())?;
    if let Some(user_canonical) = canonical_ss2022_method(&user.method) {
        if !ss2022_multi_user_supported(user_canonical) {
            return Err(Ss2022Error::MultiUserUnsupported.code().to_string());
        }
        match canonical_ss2022_method(node_method) {
            Some(node_canonical) if node_canonical == user_canonical => {}
            _ => return Err("ss2022_method_mismatch".to_string()),
        }
        let key = check_shadowsocks_password(panel_type, &user.passwd, &user.method).map_err(|err| err.code().to_string())?;
        let account = Shadowsocks2022User { key, email: e.clone(), level: 0 };
        return Ok(User {
            level: 0,
            email: e,
            account: Some(typed(TYPE_SHADOWSOCKS_2022_USER, &account)),
        });
    }
    // Only AEAD ciphers are accepted for Shadowsocks-Plugin (mirrors AEADMethod map).
    let cipher = cipher_from_string(&user.method);
    if canonical_ss2022_method(node_method).is_some() {
        return Err(if cipher == CIPHER_UNKNOWN {
            unsupported_shadowsocks_method_code(&user.method).to_string()
        } else {
            "ss2022_method_mismatch".to_string()
        });
    }
    if cipher == CIPHER_UNKNOWN {
        return Err(unsupported_shadowsocks_method_code(&user.method).to_string());
    }
    if matches!(
        cipher,
        CIPHER_AES_128_GCM | CIPHER_AES_256_GCM | CIPHER_CHACHA20_POLY1305 | CIPHER_XCHACHA20_POLY1305
    ) {
        let account = ShadowsocksAccount {
            password: user.passwd.clone(),
            cipher_type: cipher,
            iv_check: false,
        };
        return Ok(user_with_account(tag, user, typed(TYPE_SHADOWSOCKS_ACCOUNT, &account)).map_err(|err| err.to_string())?);
    }
    Err("unsupported_shadowsocks_method".to_string())
}

/// Build Xray protocol users for all panel users according to the node type.
/// Mirrors `Controller.addNewUser` + `build*User`.
pub fn build_users(panel_type: &str, node: &NodeInfo, users: &[UserInfo], tag: &str) -> Result<Vec<User>, String> {
    let mut out = Vec::with_capacity(users.len());
    let identity_error = |e: KernelIdentityError| format!("kernel user build rejected: {}", e);
    match node.node_type.as_str() {
        "V2ray" | "Vmess" | "Vless" => {
            if node.enable_vless || (node.node_type == "Vless" && node.node_type != "Vmess") {
                for u in users {
                    out.push(build_vless_user(tag, u, node).map_err(identity_error)?);
                }
            } else {
                for u in users {
                    out.push(build_vmess_user(tag, u).map_err(identity_error)?);
                }
            }
        }
        "Trojan" => {
            for u in users {
                out.push(build_trojan_user(tag, u).map_err(identity_error)?);
            }
        }
        "Shadowsocks" => {
            for u in users {
                let user = build_ss_user(tag, u, &node.cypher_method, panel_type)
                    .map_err(|reason| format!("invalid shadowsocks user uid {}: {}", u.uid, reason))?;
                out.push(user);
            }
        }
        "Shadowsocks-Plugin" => {
            for u in users {
                let user = build_ss_plugin_user(tag, u, panel_type, &node.cypher_method)
                    .map_err(|reason| format!("invalid shadowsocks plugin user uid {}: {}", u.uid, reason))?;
                out.push(user);
            }
        }
        other => return Err(format!("unsupported node type: {}", other)),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    const TEST_KEY: &str = "9f4c2a7e1b8d6035c6a0e9f2d7b1438a5c2e6f019d4b7a3c8e1f5062b9d4a7c3";

    fn user(uid: i64, uuid: &str, passwd: &str, method: &str) -> UserInfo {
        let mut user = UserInfo {
            uid,
            email: "a@b.c".into(),
            uuid: uuid.into(),
            passwd: passwd.into(),
            method: method.into(),
            ..Default::default()
        };
        bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut user)).unwrap();
        user
    }

    #[test]
    fn cipher_mapping() {
        assert_eq!(cipher_from_string("AES-128-GCM"), CIPHER_AES_128_GCM);
        assert_eq!(cipher_from_string("chacha20-ietf-poly1305"), CIPHER_CHACHA20_POLY1305);
        assert_eq!(cipher_from_string("none"), CIPHER_NONE);
        assert_eq!(cipher_from_string("weird"), CIPHER_UNKNOWN);
    }

    #[test]
    fn v2board_ss2022_real_uuid_prefix_derivation_is_strict_and_canonical() {
        // Real-format fixture: Xboard stores a raw UUIDv4 in `uuid` and builds the client key as
        // base64(substr(uuid, 0, N)). The former synthetic repeated-hex string is now deliberately
        // rejected as a placeholder/example, so it is no longer a valid success fixture.
        let raw_uuid = "7f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15";
        let expected128 = "N2YwZTZhMTEtOGMyZC00ZQ=="; // base64(ASCII first 16 bytes)
        let expected256 = "N2YwZTZhMTEtOGMyZC00ZTdiLTlhMzEtN2Q0YzJiOGU="; // base64(ASCII first 32 bytes)
        let k128 = check_shadowsocks_password("NewV2board", raw_uuid, "2022-blake3-aes-128-gcm").unwrap();
        assert_eq!(k128, expected128);
        let k256 = check_shadowsocks_password("V2board", raw_uuid, "2022-blake3-aes-256-gcm").unwrap();
        assert_eq!(k256, expected256);
        assert!(check_shadowsocks_password("NewV2board", "short", "2022-blake3-aes-256-gcm").is_err());
        // Xboard uses the same SS2022 key derivation as the V2board family.
        assert_eq!(check_shadowsocks_password("Xboard", raw_uuid, "2022-blake3-aes-256-gcm").unwrap(), k256);
        assert_eq!(check_shadowsocks_password("xboard", raw_uuid, "2022-blake3-aes-128-gcm").unwrap(), k128);
        // Method text is normalized to canonical lowercase before selecting the key size.
        assert_eq!(check_shadowsocks_password("Xboard", raw_uuid, "2022-BLAKE3-AES-128-GCM").unwrap(), k128);
        assert_eq!(check_shadowsocks_password("Xboard", raw_uuid, "2022-BLAKE3-AES-256-GCM").unwrap(), k256);
        // Multibyte credentials are rejected instead of byte-sliced; the old repeated-hex fixture is
        // now recognized as an example/placeholder.
        assert_eq!(check_shadowsocks_password("Xboard", "密码密码密码密码密码密码", "2022-blake3-aes-256-gcm").unwrap_err(), Ss2022Error::PanelCredentialNonAscii);
        assert_eq!(check_shadowsocks_password("Xboard", "0123456789abcdef0123456789abcdef0123456789", "2022-blake3-aes-256-gcm").unwrap_err(), Ss2022Error::PlaceholderKey);
        // Non-V2board panels already supply the protocol PSK: valid canonical exact-length material
        // passes through unchanged; malformed/wrong-length/placeholder material is now rejected.
        let protocol_key = "MjQ5MjBkZWNmODNmNjk2MGI4MGY3MzdhMjhlZWFmYzE="; // base64(ASCII first 32 md5 hex)
        assert_eq!(check_shadowsocks_password("SSpanel", protocol_key, "2022-blake3-aes-256-gcm").unwrap(), protocol_key);
        assert!(check_shadowsocks_password("SSpanel", raw_uuid, "2022-blake3-aes-256-gcm").is_err());
    }

    #[test]
    fn build_users_by_protocol() {
        let users = vec![user(1, "uuid-1", "pass-1", "aes-256-gcm")];
        let mut node = NodeInfo {
            node_type: "V2ray".into(),
            enable_vless: false,
            ..Default::default()
        };
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        assert_eq!(list.len(), 1);
        let alias = users[0].kernel_alias.as_ref().unwrap().as_str();
        assert_eq!(alias.len(), 64);
        assert_eq!(list[0].email, format!("tag|{}|1", alias));
        assert!(!list[0].email.contains("a@b.c") && !list[0].email.contains("uuid-1"));
        assert_eq!(list[0].account.as_ref().unwrap().r#type, TYPE_VMESS_ACCOUNT);

        node.enable_vless = true;
        node.vless_flow = "xtls-rprx-vision".into();
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        let acc = &list[0].account.as_ref().unwrap();
        assert_eq!(acc.r#type, TYPE_VLESS_ACCOUNT);
        let decoded = VlessAccount::decode(acc.value.as_slice()).unwrap();
        assert_eq!(decoded.id, "uuid-1");
        assert_eq!(decoded.flow, "xtls-rprx-vision");

        node.node_type = "Trojan".into();
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        let acc = &list[0].account.as_ref().unwrap();
        assert_eq!(acc.r#type, TYPE_TROJAN_ACCOUNT);
        let decoded = TrojanAccount::decode(acc.value.as_slice()).unwrap();
        assert_eq!(decoded.password, "uuid-1");

        node.node_type = "Shadowsocks".into();
        node.cypher_method = "aes-256-gcm".into();
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        let acc = &list[0].account.as_ref().unwrap();
        assert_eq!(acc.r#type, TYPE_SHADOWSOCKS_ACCOUNT);
        let decoded = ShadowsocksAccount::decode(acc.value.as_slice()).unwrap();
        assert_eq!(decoded.password, "pass-1");
        assert_eq!(decoded.cipher_type, CIPHER_AES_256_GCM);
    }

    #[test]
    fn alias_hmac_vector_stability_and_domain_separation() {
        // Independently computed with Python hmac/hashlib over the documented byte layout.
        let a = derive_kernel_alias(TEST_KEY, "V2board", 4115, 7001).unwrap();
        assert_eq!(a.as_str(), "ed7ca60c37afcd0f879f1d20da1c9e0d07653f708cc3e7c8e4b8aaf3ff905af0");
        assert_eq!(a.as_str().len(), 64);
        assert!(a.as_str().bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        // Same stable identity scope is deterministic.
        assert_eq!(derive_kernel_alias(TEST_KEY, "V2board", 4115, 7001).unwrap(), a);
        // Different uid, node, panel type or key gives an unrelated 256-bit pseudonym.
        for other in [
            derive_kernel_alias(TEST_KEY, "V2board", 4115, 7002).unwrap(),
            derive_kernel_alias(TEST_KEY, "V2board", 4116, 7001).unwrap(),
            derive_kernel_alias(TEST_KEY, "Xboard", 4115, 7001).unwrap(),
            derive_kernel_alias("7a1c9e3f5b2d8046a9c1e7f3502b8d46c1e9a7f3502b8d46c1e9a7f3502b8d46", "V2board", 4115, 7001).unwrap(),
        ] {
            assert_ne!(other, a);
        }
    }

    #[test]
    fn alias_is_independent_of_raw_panel_credentials_and_debug_is_redacted() {
        let mut first = user(7001, "uuid-a", "password-a", "aes-256-gcm");
        let before = first.kernel_alias.clone();
        first.email = "human@example.test".into();
        first.uuid = "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15".into();
        first.passwd = "p115-synthetic-new-passwd".into();
        bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut first)).unwrap();
        assert_eq!(first.kernel_alias, before, "proxy credential rotation must not change the alias");
        let rendered = format!("{:?}", first);
        for secret in ["human@example.test", "uuid-a", "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15", "password-a", "p115-synthetic-new-passwd"] {
            assert!(!rendered.contains(secret), "Debug leaked {secret}: {rendered}");
        }
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains(first.kernel_alias.as_ref().unwrap().as_str()));

        let mut unbound = UserInfo { uid: 9, email: "raw@example.test".into(), uuid: "raw-uuid".into(), passwd: "raw-pass".into(), ..Default::default() };
        let err = build_user_tag("tag", &unbound).unwrap_err();
        assert_eq!(err, KernelIdentityError::UnboundAlias);
        assert!(!err.to_string().contains("raw@example.test"));
        // Binding overwrites any missing/stale alias rather than accepting caller-provided state.
        bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut unbound)).unwrap();
        assert_eq!(build_user_tag("tag", &unbound).unwrap(), format!("tag|{}|9", unbound.kernel_alias.as_ref().unwrap().as_str()));
    }

    #[test]
    fn alias_key_gate_rejects_empty_examples_weak_and_placeholder_keys() {
        assert_eq!(validate_kernel_alias_key("").unwrap_err().reason, KernelAliasKeyRejection::Empty);
        for placeholder in ["123", "12345678901234567890123456789012", "test-only", "your-api-key-here", "changeme-changeme-changeme-changeme", "replace_me_replace_me_replace_me_replace_me"] {
            assert_eq!(validate_kernel_alias_key(placeholder).unwrap_err().reason, KernelAliasKeyRejection::KnownPlaceholder, "{placeholder}");
        }
        let whitespace = format!(" {} ", TEST_KEY);
        assert_eq!(validate_kernel_alias_key(&whitespace).unwrap_err().reason, KernelAliasKeyRejection::SurroundingWhitespace);
        let short = &TEST_KEY[..31];
        assert_eq!(validate_kernel_alias_key(short).unwrap_err().reason, KernelAliasKeyRejection::TooShort);
        let low_variety = "abcdegafbgcadfeagbdcfegabcdafgbedcagfb";
        assert_eq!(validate_kernel_alias_key(low_variety).unwrap_err().reason, KernelAliasKeyRejection::LowVariety);
        let repeated = "0123456789abcdef".repeat(4);
        assert!(matches!(validate_kernel_alias_key(&repeated).unwrap_err().reason, KernelAliasKeyRejection::RepeatedPattern | KernelAliasKeyRejection::TrivialSequence));
        let repeated_random_half = format!("{}{}", &TEST_KEY[..32], &TEST_KEY[..32]);
        assert_eq!(validate_kernel_alias_key(&repeated_random_half).unwrap_err().reason, KernelAliasKeyRejection::RepeatedPattern);
        let sequence = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789";
        assert!(validate_kernel_alias_key(sequence).is_err());
        // 24 x 'a' + one each of b..i: skewed frequency, enough distinct bytes, but no short block
        // repetition. Estimated information is well below 96 bits.
        let low_entropy = format!("abacadaeafagahaia{}", "a".repeat(15));
        assert_eq!(validate_kernel_alias_key(&low_entropy).unwrap_err().reason, KernelAliasKeyRejection::LowEstimatedEntropy);
        for human_phrase in [
            "passwordpasswordpasswordpassword12",
            "Admin2026Admin2026Admin2026Admin2026!",
            "qwertyqwertyqwertyqwertyqwertyqwerty",
            "Summer2026!Summer2026!Summer2026!Summer2026!",
        ] {
            let err = validate_kernel_alias_key(human_phrase).unwrap_err();
            assert!(
                matches!(err.reason, KernelAliasKeyRejection::SensitiveDictionaryWord | KernelAliasKeyRejection::ApproximateRepetition | KernelAliasKeyRejection::KnownPlaceholder | KernelAliasKeyRejection::RepeatedPattern),
                "human phrase accepted or wrong category: {human_phrase} -> {}",
                err.code()
            );
            assert!(!err.to_string().contains(human_phrase));
        }
        // A non-dictionary word plus year is still rejected by the near-periodic block check (not a
        // claim that every possible human passphrase can be detected).
        assert_eq!(validate_kernel_alias_key("Zebra2026!Zebra2026!Zebra2026!Zebra2026!x").unwrap_err().reason, KernelAliasKeyRejection::ApproximateRepetition);
        let err = validate_kernel_alias_key(short).unwrap_err();
        assert!(!err.to_string().contains(short));
        assert_eq!(err.code(), "key_too_short");
        // Representative production-shaped random secrets pass: 64 hex, 43-char base64url and a UUIDv4-like token.
        for strong in [
            TEST_KEY,
            "Zx7Qm2Lr9Vt4Kp8sNc3Wy6Hj1FdB5Gu0EaTzRk9PxQs",
            "7f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15",
        ] {
            validate_kernel_alias_key(strong).unwrap_or_else(|e| panic!("strong key rejected: {e}"));
        }
    }

    #[test]
    fn shadowsocks2022_and_plugin_use_alias_for_outer_and_inner_email_but_real_key_material() {
        // Real Xboard-format raw UUID credential (the former repeated-hex synthetic value is now
        // rejected as an example/placeholder, not a credential a real panel issues).
        let raw_uuid = "7f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15";
        let users = vec![user(7001, raw_uuid, raw_uuid, "2022-blake3-aes-256-gcm")];
        let expected_core = "N2YwZTZhMTEtOGMyZC00ZTdiLTlhMzEtN2Q0YzJiOGU="; // base64(ASCII first 32 UTF-8 bytes of raw_uuid)
        let alias = users[0].kernel_alias.as_ref().unwrap().as_str().to_string();
        let expected = format!("tag|{}|7001", alias);
        for (node_type, method) in [("Shadowsocks", "2022-blake3-aes-256-gcm"), ("Shadowsocks-Plugin", "2022-blake3-aes-256-gcm")] {
            let node = NodeInfo { node_type: node_type.into(), cypher_method: method.into(), ..Default::default() };
            let list = build_users("V2board", &node, &users, "tag").unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].email, expected);
            let acc = list[0].account.as_ref().unwrap();
            assert_eq!(acc.r#type, TYPE_SHADOWSOCKS_2022_USER);
            let decoded = Shadowsocks2022User::decode(acc.value.as_slice()).unwrap();
            assert_eq!(decoded.email, expected, "SS2022 inner account.email must carry the same pseudonym");
            assert_eq!(decoded.key, expected_core, "the real SS2022 key derivation is unchanged");
            assert!(!list[0].email.contains(raw_uuid));
        }
    }
}
