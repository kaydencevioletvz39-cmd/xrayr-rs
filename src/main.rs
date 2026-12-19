//! XrayR-rs entry point: CLI (`version`, `x25519`, default run) and S2 configuration observation.

use clap::{Parser, Subcommand};
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::Layer as _;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;
use xrayr::config::PanelConfig;
use xrayr::reload::read_config_sample;
use xrayr::runtime::App;
use xrayr::service::traffic::{traffic_disposition_json, traffic_status_json, DispositionRequest};

pub const VERSION: &str = "0.9.7";
pub const CODENAME: &str = "XrayR";
pub const INTRO: &str = "A Xray backend that supports many panels";

#[derive(Parser, Debug)]
#[command(name = "XrayR", about = INTRO, disable_version_flag = true)]
struct Cli {
    /// Config file for XrayR.
    #[arg(short = 'c', long = "config", global = true)]
    config: Option<String>,
    /// Path to the xray-core binary (default: $XRAY_BIN or `xray` from PATH).
    #[arg(long = "xray", global = true)]
    xray: Option<String>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Print current version of XrayR
    Version,
    /// Generate key pair for x25519 key exchange
    X25519 {
        /// Input private key (base64.RawURLEncoding)
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },
    /// Print a read-only, deterministic JSON snapshot of traffic accounting state (never modifies the ledger)
    TrafficStatus {
        /// Require the durable ledger to be offline/idle; fail non-zero if an active writer holds it
        #[arg(long)]
        offline: bool,
    },
    /// Apply one explicit, audited human disposition to a durable ambiguous traffic batch (offline only)
    TrafficDisposition {
        /// verify-credited | approve-resend | write-off-loss
        #[arg(long)]
        action: String,
        /// For approve-resend: confirmed-not-credited | accept-duplicate-risk
        #[arg(long)]
        basis: Option<String>,
        /// Opaque target hash from traffic-status/records
        #[arg(long)]
        target: String,
        /// Managed Xray generation from records
        #[arg(long)]
        generation: String,
        /// Derived durable batch id from records[].batch_id
        #[arg(long)]
        batch_id: String,
        /// Unique operation id; identical replay is idempotent, different payload is rejected
        #[arg(long)]
        operation_id: String,
        /// Operator identity recorded in the audit frame
        #[arg(long)]
        operator: String,
        /// Human reason recorded in the audit frame
        #[arg(long)]
        reason: String,
        /// Evidence text (required for verify-credited and confirmed-not-credited); stored as bounded summary + sha256 only
        #[arg(long)]
        evidence: Option<String>,
    },
}

fn show_version() {
    println!("{} {} ({}) [rust]", CODENAME, VERSION, INTRO);
}

fn run_x25519(input: Option<&str>) -> Result<(), String> {
    use base64::Engine;
    let mut private = [0u8; 32];
    match input {
        Some(s) if !s.is_empty() => {
            let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|e| format!("invalid private key: {}", e))?;
            if p.len() != 32 {
                return Err("invalid private key".into());
            }
            private.copy_from_slice(&p);
        }
        _ => {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut private);
        }
    }
    // Clamp like curve25519.X25519 does.
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let secret = x25519_dalek::StaticSecret::from(private);
    let public = x25519_dalek::PublicKey::from(&secret);
    println!(
        "Private key: {}\nPublic key: {}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(private),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.as_bytes())
    );
    Ok(())
}

struct LogHandle(tracing_subscriber::reload::Handle<EnvFilter, tracing_subscriber::Registry>);

/// P1-16: network/TLS dependencies log through `log`/`tracing` at DEBUG/TRACE and may include
/// request/redirect URLs (ACME Location query tokens), headers or TLS details. These targets
/// are silenced for every configured level and every RUST_LOG spelling; the application's own
/// `xrayr::*` DEBUG/TRACE logging is deliberately left enabled.
const SILENCED_TRANSPORT_LOG_TARGETS: &[&str] = &[
    // `log` crate bridge: reqwest/hyper/rustls emit through `log`, which tracing-subscriber
    // forwards with either the original crate target or the bridge's `log` target.
    "log",
    "reqwest",
    "hyper",
    "hyper_util",
    "hyper_tls",
    "hyper_rustls",
    "h2",
    "h3",
    "quinn",
    "rustls",
    "rustls_pki_types",
    "rustls_native_certs",
    "tokio_rustls",
    "native_tls",
    "tokio_native_tls",
    "schannel",
    "openssl",
    "openssl_sys",
    "security_framework",
    "webpki",
];

/// Exact crate name or a module below it (`reqwest::async_impl::client`), never an unrelated
/// prefix such as `hyper_util` being matched by `hyper`.
fn is_silenced_transport_log_target(target: &str) -> bool {
    SILENCED_TRANSPORT_LOG_TARGETS.iter().any(|crate_name| {
        target == *crate_name
            || target
                .strip_prefix(crate_name)
                .map(|rest| rest.starts_with("::") || rest.starts_with('.'))
                .unwrap_or(false)
    })
}

/// Add crate-wide `off` directives to the reloadable EnvFilter for normal level/RUST_LOG
/// configurations. A more specific RUST_LOG target directive can outrank a crate-wide one in
/// EnvFilter's prefix matching, so the fmt layer below independently drops every event whose
/// target is a silenced transport target (defence in depth for arbitrary RUST_LOG spellings).
fn harden_transport_log_filter(mut filter: EnvFilter) -> EnvFilter {
    for target in SILENCED_TRANSPORT_LOG_TARGETS {
        let directive = format!("{}=off", target)
            .parse()
            .expect("static network-log filter directive must be valid");
        filter = filter.add_directive(directive);
    }
    filter
}

fn init_logging() -> LogHandle {
    let filter = harden_transport_log_filter(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    );
    let (layer, handle) = tracing_subscriber::reload::Layer::new(filter);
    tracing_subscriber::registry()
        .with(layer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_filter(tracing_subscriber::filter::filter_fn(|meta: &tracing::Metadata<'_>| {
                    !is_silenced_transport_log_target(meta.target())
                })),
        )
        .init();
    LogHandle(handle)
}

fn apply_log_level(handle: &LogHandle, config: &PanelConfig) {
    let level = match config.log_level().to_lowercase().as_str() {
        "debug" => "debug",
        "info" => "info",
        "warning" | "warn" => "warn",
        "error" => "error",
        // "none" only silences xray-core's own logger; XrayR keeps informational logs.
        _ => "info",
    };
    let _ = handle
        .0
        .modify(|f| *f = harden_transport_log_filter(EnvFilter::new(level)));
}

fn resolve_xray_bin(cli: Option<String>) -> PathBuf {
    if let Some(p) = cli {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(p) = std::env::var("XRAY_BIN") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(if cfg!(windows) { "xray.exe" } else { "xray" })
}

/// Normal console shutdown signal. On Windows, Ctrl-Break is also a scriptable normal shutdown
/// (for example from a service wrapper / process-group probe); both paths return to the same sole
/// executor intent below. This is not a daemon or a second shutdown path.
async fn wait_for_shutdown_signal() -> &'static str {
    #[cfg(windows)]
    {
        let mut ctrl_break = tokio::signal::windows::ctrl_break().expect("register Ctrl-Break handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "ctrl_c",
            _ = ctrl_break.recv() => "ctrl_break",
        }
    }
    #[cfg(not(windows))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "ctrl_c"
    }
}

fn read_initial_config_text_once(path: &std::path::Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let before = file.metadata()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let after = file.metadata()?;
    if text.len() as u64 != after.len()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "s2_initial_unstable_read"));
    }
    Ok(text)
}

/// Bounded stable initial read. The returned text is the same complete sample that is parsed and
/// hashed as the loaded identity. Real missing/permission/invalid-UTF8 errors are returned with the
/// same `read config file ... failed: ...` shape as the archived `PanelConfig::load`.
fn read_initial_config_text(path: &std::path::Path) -> Result<String, String> {
    let original_error = |e: std::io::Error| format!("read config file {} failed: {}", path.display(), e);
    let is_unstable = |e: &std::io::Error| e.kind() == std::io::ErrorKind::Other && e.to_string() == "s2_initial_unstable_read";
    for _ in 0..5 {
        let first = match read_initial_config_text_once(path) {
            Ok(text) => text,
            Err(e) if is_unstable(&e) => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(e) => return Err(original_error(e)),
        };
        match read_initial_config_text_once(path) {
            Ok(second) if first == second => return Ok(first),
            Ok(_) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) if is_unstable(&e) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(original_error(e)),
        }
    }
    Err(format!("read config file {} failed: file did not become stable during startup", path.display()))
}

async fn run_app(cli_config: Option<String>, xray_opt: Option<String>, log_handle: &LogHandle) -> Result<(), String> {
    let config_path = PathBuf::from(cli_config.unwrap_or_else(|| "config.yml".into()));
    let config_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    // Parity with cmd/root.go: expose config location for xray/lego compatible tooling.
    std::env::set_var("XRAY_LOCATION_ASSET", &config_dir);
    std::env::set_var("XRAY_LOCATION_CONFIG", &config_dir);

    let xray_bin = resolve_xray_bin(xray_opt);
    show_version();

    // S2 startup identity: read the real bytes once, parse that exact text, and keep its digest as
    // the loaded/applied baseline. There is no second load that could mismatch the parsed bytes.
    let tracker_clock = tokio::time::Instant::now();
    let initial_text = read_initial_config_text(&config_path)?;
    let config = PanelConfig::from_yaml_str(&initial_text, &config_path).map_err(|e| e.to_string())?;
    let initial_bytes = initial_text.as_bytes().to_vec();
    drop(initial_text);
    apply_log_level(log_handle, &config);
    let app = App::start_with_reload(config, xray_bin.clone(), &initial_bytes, &config_path).await?;
    let applied_digest = app.reload_tracker_status().map(|s| s.applied_digest).unwrap_or_default();
    tracing::info!(
        event = "s5_file_reload_enabled",
        stage = "S5",
        applied_file_digest = %applied_digest,
        "S5 complete file-config loop enabled: stable legal changes use S2 content digest/debounce, S3 durable seal/generation authority, S4 official candidate/rollback primitives, and atomic ActivePlane commit. Node-only panel changes remain Deferred."
    );
    // Unconditional first post-start observation. A file changed while App::start was running is
    // compared against the pre-start loaded digest, never adopted as the new baseline.
    let now_ms = tracker_clock.elapsed().as_millis() as u64;
    let post_start = read_config_sample(&config_path);
    app.observe_reload_sample(now_ms, post_start);

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await; // skip immediate tick; the unconditional post-start sample already ran
    let shutdown_signal = wait_for_shutdown_signal();
    tokio::pin!(shutdown_signal);

    loop {
        tokio::select! {
            source = &mut shutdown_signal => {
                tracing::info!(event = "shutdown_intent", source = source, "normal shutdown intent submitted to the sole reload executor");
                let report = app.request_shutdown().await;
                if !report.confirmed_exit {
                    return Err(format!(
                        "managed xray exit was not confirmed during shutdown: {:?}",
                        report.pid
                    ));
                }
                if let Some(st) = app.s5_status() {
                    if st.unconfirmed || st.p0_2_unresolved {
                        return Err(format!(
                            "reload shutdown retained unconfirmed facts: state={} reason={}",
                            st.state.as_str(),
                            st.reason_code
                        ));
                    }
                }
                return Ok(());
            }
            _ = ticker.tick() => {
                // Every tick reads the real complete bytes; the sole S5 executor's S2 tracker
                // hashes/debounces them. This main loop is only an input source and shutdown
                // intent sender; it never stops/starts/seals/spawns directly.
                let now_ms = tracker_clock.elapsed().as_millis() as u64;
                let sample = read_config_sample(&config_path);
                app.observe_reload_sample(now_ms, sample);
            }
        }
    }
}

#[cfg(test)]
mod p116_log_filter_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(self.0.clone())
        }
    }

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Mirrors `init_logging`/`apply_log_level`: hardened EnvFilter + fmt layer guard using the
    /// same production predicate, with an in-memory writer so dependency output can be asserted.
    fn capture_with_filter(base: &str, emit: impl FnOnce()) -> String {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let filter = harden_transport_log_filter(EnvFilter::new(base));
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_ansi(false)
            .with_writer(Capture(bytes.clone()))
            .with_filter(tracing_subscriber::filter::filter_fn(|meta: &tracing::Metadata<'_>| {
                !is_silenced_transport_log_target(meta.target())
            }));
        let subscriber = tracing_subscriber::registry().with(filter).with(fmt_layer);
        {
            // `SubscriberInitExt::set_default` also installs the `log` -> tracing bridge, so real
            // reqwest/hyper `log::debug!` records can be captured, not only tracing! events.
            let _guard = subscriber.set_default();
            emit();
        }
        let captured = bytes.lock().unwrap().clone();
        String::from_utf8(captured).unwrap_or_default()
    }

    /// Deliberately unhardened control subscriber: proves the real reqwest dependency emits the
    /// Location URL at DEBUG/TRACE through the log bridge in this exact test setup.
    fn capture_without_hardening(base: &str, emit: impl FnOnce()) -> String {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(EnvFilter::new(base)).with(
            tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_ansi(false)
                .with_writer(Capture(bytes.clone())),
        );
        {
            let _guard = subscriber.set_default();
            emit();
        }
        let captured = bytes.lock().unwrap().clone();
        String::from_utf8(captured).unwrap_or_default()
    }

    #[test]
    fn transport_dependency_targets_are_silenced_at_debug_trace_and_rust_log_overrides() {
        let token = "P116_LOG_LOCATION_QUERY_TOKEN_CANARY";
        let bases = [
            "trace",
            "debug",
            "info",
            "trace,reqwest=trace,hyper=trace,hyper_util=trace,h2=trace,rustls=trace,native_tls=trace,log=trace",
            "trace,reqwest::async_impl::client=trace,hyper_util::client::legacy::connect::http=trace,rustls::client::hs=trace",
            "debug,h2=trace,rustls=trace,native_tls=trace,hyper=trace",
        ];
        for base in bases {
            let output = capture_with_filter(base, || {
                tracing::debug!(target: "reqwest::async_impl::client", "redirect policy disallowed redirection to 'https://acme.example.invalid/target?token={}', token", token);
                tracing::debug!(target: "reqwest::connect", "proxy/connect detail token={}", token);
                tracing::debug!(target: "hyper::proto::h1::role", "header detail token={}", token);
                tracing::debug!(target: "hyper_util::client::legacy::connect::http", "connect detail token={}", token);
                tracing::trace!(target: "h2::codec::framed_read", "frame detail token={}", token);
                tracing::trace!(target: "rustls::client::hs", "handshake detail token={}", token);
                tracing::debug!(target: "native_tls::backend::schannel", "tls detail token={}", token);
                tracing::debug!(target: "tokio_rustls::client::tls_stream", "tls detail token={}", token);
                tracing::debug!(target: "log", "bridged dependency detail token={}", token);
                tracing::debug!(target: "xrayr::cert::acme", "P116_APP_DEBUG_SENTINEL");
                tracing::trace!(target: "xrayr::cert::dns", "P116_APP_TRACE_SENTINEL");
            });
            assert!(
                !output.contains(token),
                "filter base {base:?} leaked dependency token into logs: {output}"
            );
            assert!(
                !output.contains("redirect policy disallowed"),
                "filter base {base:?} leaked reqwest redirect target: {output}"
            );
            if base == "info" {
                assert!(
                    !output.contains("P116_APP_DEBUG_SENTINEL"),
                    "info level must not emit application debug events: {output}"
                );
            } else {
                assert!(
                    output.contains("P116_APP_DEBUG_SENTINEL"),
                    "application debug logging must stay enabled for {base:?}: {output}"
                );
            }
            if base.starts_with("trace") {
                assert!(
                    output.contains("P116_APP_TRACE_SENTINEL"),
                    "application trace logging must stay enabled for {base:?}: {output}"
                );
            }
        }
    }

    #[test]
    fn transport_target_matcher_is_crate_scoped_and_never_matches_application_targets() {
        for silenced in [
            "log",
            "log::reqwest",
            "reqwest",
            "reqwest::async_impl::client",
            "hyper",
            "hyper::proto::h1",
            "hyper_util::client::legacy",
            "hyper_tls::connector",
            "hyper_rustls::connector",
            "h2::codec",
            "h3::client",
            "quinn::connection",
            "rustls::client::hs",
            "rustls_pki_types",
            "tokio_rustls::client",
            "native_tls::backend",
            "tokio_native_tls",
            "schannel::context",
            "openssl::ssl",
            "openssl_sys",
            "webpki::verify",
        ] {
            assert!(is_silenced_transport_log_target(silenced), "{silenced:?} must be silenced");
        }
        for allowed in [
            "xrayr::cert::acme",
            "xrayr::cert::dns",
            "xrayr::service::controller",
            "hyperion::application",
            "reqwest_helper::app",
            "logger",
            "logical::audit",
            "",
        ] {
            assert!(!is_silenced_transport_log_target(allowed), "{allowed:?} must stay visible");
        }
    }

    #[test]
    fn real_reqwest_redirect_debug_is_suppressed_by_production_filter_at_trace() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let bases = [
            "trace",
            "debug",
            "trace,reqwest::async_impl::client=trace,hyper_util=trace,h2=trace,log=trace",
        ];
        let expected_requests = 1 + bases.len();
        let server = std::thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/target?token={}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    port, "P116_REQWEST_LOG_LOCATION_CANARY"
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });
        let probe = || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap();
                let resp = client
                    .get(format!("http://127.0.0.1:{}/start", port))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status().as_u16(), 302, "redirect must not be followed");
            });
            tracing::debug!(target: "xrayr::cert::acme", "P116_APP_DEBUG_WITH_REAL_REQWEST");
        };
        // Control: without the P1-16 hardening the real dependency logs the Location URL.
        let control = capture_without_hardening("trace", probe);
        assert!(
            control.contains("redirect policy disallowed") || control.contains("P116_REQWEST_LOG_LOCATION_CANARY"),
            "control must demonstrate real reqwest redirect logging: {control}"
        );
        // Hardened production filter, including a more specific RUST_LOG-style override.
        for base in bases {
            let output = capture_with_filter(base, probe);
            assert!(
                !output.contains("P116_REQWEST_LOG_LOCATION_CANARY"),
                "real reqwest Location token leaked at {base:?}: {output}"
            );
            assert!(!output.contains("redirect policy disallowed"), "reqwest redirect log leaked at {base:?}: {output}");
            assert!(
                output.contains("P116_APP_DEBUG_WITH_REAL_REQWEST"),
                "application debug must remain visible at {base:?}: {output}"
            );
        }
        server.join().unwrap();
    }
}

#[tokio::main]
async fn main() {
    let log_handle = init_logging();
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Version) => show_version(),
        Some(Commands::X25519 { input }) => {
            if let Err(e) = run_x25519(input.as_deref()) {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
        Some(Commands::TrafficStatus { offline }) => {
            // Read-only export: stdout carries only deterministic pretty JSON + newline; errors go to
            // stderr with non-zero exit. This branch never starts App/TrafficManager or writes files.
            let config_path = PathBuf::from(cli.config.unwrap_or_else(|| "config.yml".into()));
            match traffic_status_json(&config_path, offline) {
                Ok(text) => {
                    use std::io::Write as _;
                    let mut stdout = std::io::stdout().lock();
                    let _ = stdout.write_all(text.as_bytes());
                    let _ = stdout.flush();
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::TrafficDisposition {
            action,
            basis,
            target,
            generation,
            batch_id,
            operation_id,
            operator,
            reason,
            evidence,
        }) => {
            // Offline, exclusive-ledger-lock, single-frame audited disposition. stdout only carries
            // the deterministic JSON receipt on success; all errors go to stderr and exit non-zero.
            let config_path = PathBuf::from(cli.config.unwrap_or_else(|| "config.yml".into()));
            let req = DispositionRequest {
                action,
                basis,
                target,
                generation,
                batch_id,
                operation_id,
                operator,
                reason,
                evidence,
            };
            match traffic_disposition_json(&config_path, &req) {
                Ok(text) => {
                    use std::io::Write as _;
                    let mut stdout = std::io::stdout().lock();
                    let _ = stdout.write_all(text.as_bytes());
                    let _ = stdout.flush();
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        None => {
            if let Err(e) = run_app(cli.config, cli.xray, &log_handle).await {
                tracing::error!("{}", e);
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }
}
