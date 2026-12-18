//! Plain static guardrails for the S1 single-owner boundary. No build feature switch is involved.

#[test]
fn s1_only_reload_executor_can_reach_raw_xray_lifecycle() {
    let runtime = include_str!("../src/runtime.rs");
    let main = include_str!("../src/main.rs");
    let controller = include_str!("../src/service/controller.rs");
    let xray = include_str!("../src/xray/mod.rs");
    let reload = include_str!("../src/reload.rs");

    // Old destructive paths are gone from production modules.
    assert!(!runtime.contains("reload_with_node_change"), "old direct node reload must not remain callable");
    assert!(!runtime.contains("XrayInstance"), "runtime may not own or invoke raw xray lifecycle");
    assert!(!runtime.contains(".start(&xray_config)"), "runtime may not launch xray itself");
    assert!(runtime.contains("ReloadExecutor::initial_start"), "runtime must delegate initial launch to executor");
    assert!(runtime.contains("self.reload.request_shutdown()"), "shutdown must be an intent to executor");
    assert!(!controller.contains("app.reload_with_node_change"), "controller may not directly restart xray");
    assert!(controller.contains("app.reload.defer_node_change"), "node desire must be a deferred report");

    // Main only observes mtime and reports; only one initial App::start remains.
    assert_eq!(main.matches("App::start(").count(), 1, "only the initial App::start may remain in main");
    assert_eq!(main.matches("PanelConfig::load(").count(), 1, "main may only load the initial config");
    assert!(!main.contains("app.shutdown"), "main must not use the old direct stop path");
    assert!(!main.contains("App::start(new_config"), "main must not rebuild App on edits");
    assert!(main.contains("app.request_shutdown().await"), "Ctrl-C must submit intent to the executor");
    assert!(main.contains("defer_file_change"), "file changes must only be deferred/reported");

    // Raw lifecycle APIs are capability-gated crate-private operations; no old start/self-stop stays.
    assert!(xray.contains("pub(crate) async fn launch_initial"), "initial raw launch must be crate-private");
    assert!(xray.contains("pub(crate) async fn stop_once"), "raw stop must be crate-private");
    assert!(!xray.contains("pub async fn start("), "public raw start must not exist outside test-utils facade");
    assert!(!xray.contains("pub async fn stop("), "public raw stop must not exist outside test-utils facade");
    assert!(!xray.contains("self.stop().await"), "old start-with-embedded-self-stop must not remain");
    assert!(!xray.contains(".kill_on_drop(true)"), "implicit drop-kill must not remain in production");
    assert!(!xray.contains("impl Drop for XrayInstance"), "no Drop impl may stop twice or hide unconfirmed exit");
    assert!(reload.contains("pub(crate) struct LifecycleToken(());"), "token constructor must stay private to reload module");
    assert!(reload.contains("pub(crate) async fn initial_start"), "only executor constructs the owned instance");
}

#[test]
fn s1_test_only_raw_facade_is_feature_gated() {
    let reload = include_str!("../src/reload.rs");
    let feature_impl = reload.find("#[cfg(feature = \"test-utils\")]").expect("test-utils facade marker");
    let facade = &reload[feature_impl..];
    assert!(facade.contains("impl XrayInstance"), "raw public launch/stop facade must be inside test-utils gate");
    assert!(facade.contains("pub fn new("), "existing protocol test helper is test-utils only");
    let production = &reload[..feature_impl];
    assert!(!production.contains("impl XrayInstance"), "production reload module must not expose raw test facade");
}
