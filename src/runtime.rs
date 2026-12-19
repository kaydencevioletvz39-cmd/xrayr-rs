//! Runtime orchestration: owns the controllers, the supervised xray process, the limiter, the
//! audit rules and the access-log event pipeline. Equivalent of `panel/panel.go` +
//! `cmd/root.go` run loop.

use crate::api::{build_api, NodeInfo, UserInfo};
use crate::cert::CertManager;
use crate::common::accesslog::{run_tailer, AccessEvent};
use crate::common::limiter::Limiter;
use crate::common::rule::RuleManager;
use crate::config::PanelConfig;
use crate::reload::{ObserveErrorKind, ReloadExecutor, S5Handle, S5Status, ShutdownReport};
use crate::service::controller::{node_needs_cert, Controller};
use crate::service::traffic::TrafficManager;
use crate::xray::config_gen::{build_config, NodeSpec};
use crate::xray::XrayClient;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

fn pick_free_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("pick free api port failed: {}", e))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("pick free api port failed: {}", e))
}

/// Effective controller fields captured for one committed plane. Runtime mutable state lives in
/// the shared `Controller` interiors; this snapshot is the reportable/observable contract used by
/// the S5 linearization check and by readers that must not mix two generations.
#[derive(Clone)]
pub struct EffectiveControllerView {
    pub node: NodeInfo,
    pub tag: String,
    pub users: Vec<UserInfo>,
}

/// One atomically publishable active plane. Building a candidate never mutates this value; only
/// the sole ReloadExecutor may publish a new Arc at the S5 linearization point.
pub struct ActivePlane {
    pub generation: String,
    pub traffic: Arc<TrafficManager>,
    pub xray_client: XrayClient,
    pub pid: Option<u32>,
    pub api_port: u16,
    pub access_log: String,
    pub applied_digest: String,
    pub controllers: Vec<Arc<Controller>>,
    pub controller_views: Vec<EffectiveControllerView>,
    pub rules: Arc<RuleManager>,
    pub limiter: Arc<Limiter>,
}

impl ActivePlane {
    pub fn captures(&self, controller: &Arc<Controller>) -> bool {
        self.controllers.iter().any(|c| Arc::ptr_eq(c, controller))
    }

    pub fn views(&self) -> Vec<EffectiveControllerView> {
        self.controllers
            .iter()
            .map(|c| EffectiveControllerView { node: c.node(), tag: c.current_tag(), users: c.current_users() })
            .collect()
    }
}

pub struct App {
    pub config: PanelConfig,
    pub config_dir: PathBuf,
    pub traffic: Arc<TrafficManager>,
    pub xray_bin: PathBuf,
    pub cert_manager: Arc<CertManager>,
    pub controllers: Vec<Arc<Controller>>,
    /// S1 sole owner/executor of the managed xray lifecycle. It exposes intent/report/status
    /// methods only; callers cannot obtain or directly stop/restart the owned process.
    pub reload: Arc<ReloadExecutor>,
    pub xray_client: XrayClient,
    pub api_port: u16,
    pub access_log: String,
    pub op_lock: tokio::sync::Mutex<()>,
    pub limiter: Arc<Limiter>,
    pub rules: Arc<RuleManager>,
    pub access_tx: broadcast::Sender<AccessEvent>,
    pub shutdown_tx: watch::Sender<bool>,
    pub tasks: Mutex<Vec<JoinHandle<()>>>,
    /// S5 current plane. Legacy public fields above remain the initial G0 handles for archive
    /// compatibility; new sampling/access/monitor readers take this snapshot each operation.
    pub active_plane: RwLock<Arc<ActivePlane>>,
    /// S5 planned-maintenance gate: controller monitor cycles hold a read guard; the sole reload
    /// executor holds the write guard from the old final sample through stop/candidate/rollback
    /// commit. This is coordination, not a second executor.
    pub(crate) reload_gate: tokio::sync::RwLock<()>,
    /// True only after the old instance was stopped and until a replacement/rollback plane is
    /// atomically published. Monitors never sample while frozen.
    pub(crate) s5_frozen: AtomicBool,
    /// Sole S5 task handle, present only in production main / explicit test-utils construction.
    pub(crate) s5: Mutex<Option<Arc<S5Handle>>>,
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) s5_hooks: Option<Arc<crate::reload::s5::S5TestHooks>>,
}

impl App {
    pub async fn start(config: PanelConfig, xray_bin: PathBuf) -> Result<Arc<App>, String> {
        Self::start_internal(config, xray_bin, None, None).await
    }

    /// Production main entry: starts the one S5 executor together with the initial S1/S3 ownership.
    pub async fn start_with_reload(config: PanelConfig, xray_bin: PathBuf, initial_bytes: &[u8], config_path: &std::path::Path) -> Result<Arc<App>, String> {
        Self::start_internal(config, xray_bin, Some((initial_bytes.to_vec(), config_path.to_path_buf())), Some(crate::reload::s5_impl::S5RuntimeConfig::production())).await
    }

    /// Test-utils construction with shortened real timings/manual clock/labelled fault hooks.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn start_with_reload_for_test(
        config: PanelConfig,
        xray_bin: PathBuf,
        initial_bytes: &[u8],
        config_path: &std::path::Path,
        options: crate::reload::s5::S5TestOptions,
    ) -> Result<Arc<App>, String> {
        let runtime = crate::reload::s5_impl::runtime_config_from_test(options);
        Self::start_internal(config, xray_bin, Some((initial_bytes.to_vec(), config_path.to_path_buf())), Some(runtime)).await
    }

    async fn start_internal(config: PanelConfig, xray_bin: PathBuf, initial_identity: Option<(Vec<u8>, PathBuf)>, s5_runtime: Option<crate::reload::s5_impl::S5RuntimeConfig>) -> Result<Arc<App>, String> {
        let config_dir = std::fs::canonicalize(&config.config_dir).unwrap_or_else(|_| config.config_dir.clone());
        // P0-2 slice 1: one traffic ledger for this App lifetime. A damaged/unwritable ledger never
        // aborts startup; the manager simply fails closed for reporting and logs the error.
        let traffic = TrafficManager::open(&config_dir);

        // Controllers: build API clients and fetch initial node info / users.
        let mut controllers: Vec<Arc<Controller>> = Vec::new();
        for node_cfg in &config.nodes {
            let api = match build_api(&node_cfg.panel_type, node_cfg.api_config.clone()) {
                Ok(a) => a,
                Err(e) => return Err(e),
            };
            let ctrl = Controller::new(node_cfg.panel_type.clone(), api, node_cfg.controller_config.clone());
            if let Err(e) = ctrl.initialize().await {
                return Err(e);
            }
            controllers.push(ctrl);
        }

        // API port + access log path
        let api_port = pick_free_port()?;
        let access_log = match config.access_log_path() {
            Some(p) => {
                let path = config.resolve_path(p);
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                path.display().to_string()
            }
            None => config_dir.join("access.log").display().to_string(),
        };

        let cert_manager = Arc::new(CertManager::new(&config_dir));
        let xray_client = XrayClient::new(api_port, Duration::from_secs(10))?;

        // Resolve certificates and build the initial config.
        let specs = build_node_specs(&config, &controllers, &cert_manager).await?;
        let xray_config = build_config(&config, &specs, api_port, &access_log)?;
        // The only initial launch; on success ownership is already inside the reload executor.
        let reload = ReloadExecutor::initial_start(xray_bin.clone(), config_dir.clone(), api_port, access_log.clone(), &xray_config).await?;

        let limiter = Arc::new(Limiter::new(Duration::from_secs(
            config.nodes.iter().map(|n| n.controller_config.update_periodic).max().unwrap_or(60).max(30) * 2,
        )));
        let rules = Arc::new(RuleManager::new());
        let (access_tx, _) = broadcast::channel::<AccessEvent>(8192);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let initial_pid = reload.status().await.pid;
        let plane = ActivePlane {
            generation: traffic.generation().to_string(),
            traffic: traffic.clone(),
            xray_client: xray_client.clone(),
            pid: initial_pid,
            api_port,
            access_log: access_log.clone(),
            applied_digest: reload.last_good_digest().await,
            controller_views: controllers
                .iter()
                .map(|c| EffectiveControllerView { node: c.node(), tag: c.current_tag(), users: c.current_users() })
                .collect(),
            controllers: controllers.clone(),
            rules: rules.clone(),
            limiter: limiter.clone(),
        };
        #[cfg(any(test, feature = "test-utils"))]
        let s5_hooks = s5_runtime.as_ref().and_then(|r| r.hooks.clone());
        let app = Arc::new(App {
            config,
            config_dir,
            traffic,
            xray_bin,
            cert_manager,
            controllers,
            reload,
            xray_client,
            api_port,
            access_log,
            op_lock: tokio::sync::Mutex::new(()),
            limiter,
            rules,
            access_tx,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            active_plane: RwLock::new(Arc::new(plane)),
            reload_gate: tokio::sync::RwLock::new(()),
            s5_frozen: AtomicBool::new(false),
            s5: Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            s5_hooks,
        });

        // Register users, limiters and rules for every controller.
        for ctrl in &app.controllers {
            let tag = ctrl.current_tag();
            let node = ctrl.node();
            let users = ctrl.current_users();
            ctrl.mark_kernel_reset();
            let report = ctrl.reconcile_users(&app.xray_client).await;
            if report.converged {
                tracing::info!(node_id = ctrl.client_info.node_id, "user sync: {}", report.summary());
            } else {
                // Partial registration is an explicit pending state, never a successful "all users added"; the
                // periodic controller monitor retries these operations even while the panel keeps returning 304.
                tracing::warn!(
                    node_id = ctrl.client_info.node_id,
                    desired = report.desired,
                    applied = report.applied,
                    pending = report.pending,
                    "user sync NOT converged after startup; pending operations will be retried: {}",
                    report.summary()
                );
            }
            if let Err(e) = app
                .limiter
                .add_inbound_limiter(
                    &tag,
                    &crate::common::limiter::global_panel_scope(&ctrl.panel_type, &ctrl.client_info.api_host),
                    node.speed_limit,
                    &users,
                    &ctrl.config.global_device_limit,
                )
            {
                tracing::error!("add inbound limiter failed: {}", e);
            }
            if !ctrl.config.disable_get_rule {
                match ctrl.api.get_node_rule().await {
                    Ok(list) if !list.is_empty() => app.rules.update_rule(&tag, list),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("Get rule list failed: {}", e),
                }
            }
        }

        // Spawn background tasks.
        let mut handles: Vec<JoinHandle<()>> = Vec::new();

        // Access log tailer
        {
            let path = PathBuf::from(&app.access_log);
            let tx = app.access_tx.clone();
            let shutdown = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                run_tailer(path, tx, shutdown).await;
            }));
        }

        // Access event dispatcher: limiter + audit rules
        {
            let app_ref = app.clone();
            let mut shutdown = shutdown_rx.clone();
            let mut rx = app.access_tx.subscribe();
            handles.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { break; }
                        }
                        ev = rx.recv() => {
                            match ev {
                                Ok(ev) => app_ref.handle_access_event(ev).await,
                                Err(broadcast::error::RecvError::Lagged(n)) => {
                                    tracing::warn!("access event channel lagged, dropped {} events", n);
                                }
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            }));
        }

        // Per-controller periodic monitors
        for ctrl in &app.controllers {
            let app_ref = app.clone();
            let ctrl = ctrl.clone();
            let mut shutdown = shutdown_rx.clone();
            let period = Duration::from_secs(ctrl.config.update_periodic.max(1));
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await; // skip immediate tick
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            ctrl.monitor(&app_ref).await;
                        }
                    }
                }
            }));
        }

        *app.tasks.lock().unwrap() = handles;
        tracing::info!(
            "XrayR started: {} controller(s), api port {}, access log {}",
            app.controllers.len(),
            app.api_port,
            app.access_log
        );
        if let (Some((bytes, path)), Some(runtime)) = (initial_identity, s5_runtime) {
            let handle = crate::reload::start_s5_engine(&app, &bytes, &path, runtime);
            *app.s5.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
        }
        Ok(app)
    }

    pub fn observe_reload_sample(&self, now_ms: u64, sample: Result<Vec<u8>, ObserveErrorKind>) {
        if let Some(h) = self.s5.lock().unwrap_or_else(|p| p.into_inner()).clone() {
            h.observe(now_ms, sample);
        }
    }

    pub fn s5_status(&self) -> Option<S5Status> {
        self.s5.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|h| h.status())
    }

    pub fn reload_tracker_status(&self) -> Option<crate::reload::ConfigTrackerStatus> {
        self.s5.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|h| h.tracker_status())
    }

    /// Explicit audited human retry for the current stable legal candidate. It resets only that
    /// version's automatic attempt/isolation state; it never bypasses S3 seal or S4 readiness.
    pub fn manual_reload_retry(&self, operator: &str, reason: &str) -> Result<(), &'static str> {
        let h = self.s5.lock().unwrap_or_else(|p| p.into_inner()).clone().ok_or("s5_executor_not_enabled")?;
        h.manual_retry(operator, reason);
        Ok(())
    }

    /// Controller monitor -> sole reload executor desire boundary for a fully validated panel
    /// node/user snapshot. It never mutates the effective plane/process; it only replaces the
    /// latest pending node version or cancels it when the panel returned the effective node.
    pub fn submit_node_desire(&self, key: &str, node: &NodeInfo, users: &[UserInfo]) -> bool {
        match self.s5.lock().unwrap_or_else(|p| p.into_inner()).clone() {
            Some(h) => h.submit_node_desire(key, node, users),
            None => false,
        }
    }

    pub fn xray_client(&self) -> XrayClient {
        self.current_plane().xray_client.clone()
    }

    /// Snapshot of the currently committed production plane. Cheap Arc clone; an in-progress
    /// reader keeps its old snapshot and never mixes fields from a newer generation.
    pub fn current_plane(&self) -> Arc<ActivePlane> {
        self.active_plane.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Sole executor publication hook. It atomically swaps the whole current plane and starts
    /// monitor tasks for newly committed controllers; old controller tasks become stale by
    /// pointer identity and cannot sample the new generation. No config/ledger I/O is done here.
    pub(crate) fn publish_active_plane(self: &Arc<Self>, plane: ActivePlane) {
        let new_controllers = plane.controllers.clone();
        {
            let mut slot = self.active_plane.write().unwrap_or_else(|p| p.into_inner());
            *slot = Arc::new(plane);
        }
        let mut handles = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        for ctrl in new_controllers {
            let app_ref = self.clone();
            let ctrl2 = ctrl.clone();
            let mut shutdown = self.shutdown_tx.subscribe();
            let period = Duration::from_secs(ctrl.config.update_periodic.max(1));
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
                        _ = ticker.tick() => {
                            if !app_ref.current_plane().captures(&ctrl2) { break; }
                            ctrl2.monitor(&app_ref).await;
                        }
                    }
                }
            }));
        }
    }

    async fn handle_access_event(&self, ev: AccessEvent) {
        let plane = self.current_plane();
        let _ = plane.limiter.on_access(&ev).await;
        if ev.email.is_empty() {
            return;
        }
        // Attribution requires an exact bound kernel label in the current plane's limiter registry.
        // Legacy raw lines (including ones re-read after truncation/rotation) and malformed lines are
        // never attributed to a user and are never echoed into rule/application logs.
        if plane.limiter.resolve_bound_uid(&ev.inbound_tag, &ev.email).is_none() {
            return;
        }
        if plane.rules.detect(&ev.inbound_tag, &ev.dest, &ev.email) {
            tracing::error!("User {} access {} reject by rule", ev.email, ev.dest);
        }
    }

    /// Compatibility intent adapter for callers/tests. It does not own or directly stop xray:
    /// after stopping background work it submits the sole shutdown intent to `self.reload`.
    pub async fn shutdown(&self) -> ShutdownReport {
        self.request_shutdown().await
    }

    /// Normal shutdown intent: stop background tasks, then ask the sole lifecycle executor to make
    /// its one stop attempt and report the real exit confirmation (or lack of it).
    pub async fn request_shutdown(&self) -> ShutdownReport {
        let _ = self.shutdown_tx.send(true);
        let s5 = self.s5.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(h) = s5 {
            h.cancel();
            if let Some(task) = h.take_task() {
                if let Err(e) = task.await {
                    tracing::warn!(event = "s5_executor_join_error", "S5 executor task ended without a normal return: {}", e.is_panic());
                }
            }
        }
        // Give tasks a moment to observe the shutdown signal, then abort the rest.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let handles: Vec<JoinHandle<()>> = self.tasks.lock().unwrap().drain(..).collect();
        for h in handles {
            h.abort();
        }
        let report = self.reload.request_shutdown().await;
        if report.confirmed_exit {
            tracing::info!(
                event = "xrayr_stopped",
                pid = ?report.pid,
                confirmed_exit = true,
                "XrayR stopped after confirmed managed xray exit"
            );
        } else {
            tracing::warn!(
                event = "xrayr_stop_unconfirmed",
                pid = ?report.pid,
                confirmed_exit = false,
                detail = %report.detail,
                "XrayR shutdown finished without confirmed managed xray exit"
            );
        }
        report
    }
}

/// Build `NodeSpec`s for all controllers, resolving TLS certificates through the cert manager.
async fn build_node_specs(
    config: &PanelConfig,
    controllers: &[Arc<Controller>],
    cert_manager: &Arc<CertManager>,
) -> Result<Vec<NodeSpec>, String> {
    let mut specs = Vec::with_capacity(controllers.len());
    for ctrl in controllers {
        let node = ctrl.node();
        let cert_files = if node_needs_cert(&ctrl.config, &node) {
            Some(cert_manager.ensure_cert(&ctrl.config.cert_config).await?)
        } else {
            None
        };
        specs.push(NodeSpec {
            tag: ctrl.current_tag(),
            node,
            controller: ctrl.config.clone(),
            cert_files,
        });
    }
    let _ = config;
    Ok(specs)
}
