//! AgentV Shield tray app: status in the tray, a live activity window, OS
//! notifications for warnings, and a focused dialog for paused actions.
//! All data comes from agentvd over the per-user admin pipe/socket.

mod daemon;

use serde_json::Value;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_notification::NotificationExt;

#[derive(Default)]
struct Shared {
    info: Mutex<Option<daemon::Info>>,
    connected: Mutex<bool>,
    last_notify: Mutex<Option<Instant>>,
    suppressed: Mutex<u32>,
    flags_seen: Mutex<u32>,
    /// Why the background service could not be started, for the window.
    start_error: Mutex<Option<String>>,
    /// View to show when the main window next loads (tray menu, --show,
    /// or a second launch).
    want_view: Mutex<Option<String>>,
}

const VIEWS: [&str; 5] = ["overview", "activity", "sessions", "rules", "settings"];

/// The view named by `--show <view>` in args, if it is one of ours.
fn view_arg(args: &[String]) -> Option<String> {
    let i = args.iter().position(|a| a == "--show")?;
    let v = args.get(i + 1)?;
    VIEWS.contains(&v.as_str()).then(|| v.clone())
}

// ------------------------------------------------------------ daemon info

/// Finds the agentv CLI: $AGENTV_CLI, next to this executable,
/// then PATH.
fn cli_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("AGENTV_CLI") {
        return p.into();
    }
    let name = if cfg!(windows) { "agentv.exe" } else { "agentv" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(name);
            if p.exists() {
                return p;
            }
        }
    }
    name.into()
}

fn cli(args: &[&str]) -> Result<std::process::Output, String> {
    let mut cmd = Command::new(cli_path());
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().map_err(|e| format!("cannot run {}: {e}", cli_path().display()))
}

fn load_info() -> Result<daemon::Info, String> {
    let out = cli(&["ui-info"])?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    Ok(daemon::Info {
        endpoint: v["endpoint"].as_str().unwrap_or_default().to_string(),
        token: v["token"].as_str().unwrap_or_default().to_string(),
    })
}

async fn info(state: &Shared) -> Result<daemon::Info, String> {
    if let Some(i) = state.info.lock().unwrap().clone() {
        return Ok(i);
    }
    let i = tauri::async_runtime::spawn_blocking(load_info).await.map_err(|e| e.to_string())??;
    *state.info.lock().unwrap() = Some(i.clone());
    Ok(i)
}

// ------------------------------------------------------------ commands

/// Paths the UI may read. Anything else is refused, so a compromised page
/// cannot use the tray as a general proxy to the admin API.
const GET_ALLOWED: &[&str] = &[
    "/v1/status", "/v1/events", "/v1/sessions", "/v1/rules", "/v1/settings", "/v1/allowlist", "/v1/pending", "/v1/verify",
];

fn path_ok(path: &str) -> bool {
    path.starts_with("/v1/")
        && path.len() < 512
        && path.chars().all(|c| c.is_ascii_alphanumeric() || "/._-?=&%:".contains(c))
}

#[tauri::command]
async fn api_get(state: State<'_, Shared>, path: String) -> Result<Value, String> {
    let base = path.split('?').next().unwrap_or("");
    if !path_ok(&path) || !GET_ALLOWED.contains(&base) {
        return Err(format!("not allowed: {base}"));
    }
    let i = info(&state).await?;
    daemon::request(&i, "GET", &path, None).await
}

#[tauri::command]
async fn api_send(state: State<'_, Shared>, method: String, path: String, body: Value) -> Result<Value, String> {
    let ok = path_ok(&path)
        && !path.contains('?')
        && match method.as_str() {
            "POST" => path == "/v1/decide",
            "PUT" => path == "/v1/settings" || path == "/v1/pausing" || (path.starts_with("/v1/rules/") && path.ends_with("/mode")),
            "DELETE" => path.starts_with("/v1/allowlist/") || path == "/v1/events",
            _ => false,
        };
    if !ok {
        return Err(format!("not allowed: {method} {path}"));
    }
    let i = info(&state).await?;
    daemon::request(&i, &method, &path, Some(&body)).await
}

/// Starts the background service (a no-op when it runs).
fn start_service() -> Result<(), String> {
    let out = cli(&["start"])?;
    if out.status.success() {
        return Ok(());
    }
    let e = String::from_utf8_lossy(&out.stderr);
    let e = e.trim().rsplit('\n').next().unwrap_or("").trim_start_matches("error: ");
    Err(e.to_string())
}

#[tauri::command]
async fn start_daemon(state: State<'_, Shared>) -> Result<(), String> {
    let r = tauri::async_runtime::spawn_blocking(start_service).await.map_err(|e| e.to_string())?;
    *state.start_error.lock().unwrap() = r.as_ref().err().cloned();
    r
}

#[tauri::command]
fn start_error(state: State<'_, Shared>) -> Option<String> {
    state.start_error.lock().unwrap().clone()
}

/// Connects Claude Code (installs the hooks in the user's settings),
/// disconnects it, or reports whether it is connected.
#[tauri::command]
async fn claude_code(action: String) -> Result<String, String> {
    let args: &'static [&'static str] = match action.as_str() {
        "check" => &["setup", "claude-code", "--check"],
        "connect" => &["setup", "claude-code"],
        "disconnect" => &["unsetup", "claude-code"],
        _ => return Err("unknown action".into()),
    };
    let out = tauri::async_runtime::spawn_blocking(move || cli(args)).await.map_err(|e| e.to_string())??;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().trim_start_matches("error: ").to_string())
    }
}

/// CA actions run the CLI; `install` shows the OS consent dialog.
#[tauri::command]
async fn ca_action(action: String) -> Result<String, String> {
    if !["status", "install", "uninstall"].contains(&action.as_str()) {
        return Err("unknown CA action".into());
    }
    let out = tauri::async_runtime::spawn_blocking(move || cli(&["ca", &action])).await.map_err(|e| e.to_string())??;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() { Ok(text) } else { Err(text) }
}

#[tauri::command]
fn connection(state: State<'_, Shared>) -> bool {
    *state.connected.lock().unwrap()
}

/// The view the main window should open on (asked once, at load).
#[tauri::command]
fn start_view(state: State<'_, Shared>) -> Option<String> {
    state.want_view.lock().unwrap().take()
}

// ------------------------------------------------------------ windows

/// Opens the main window on a given view (or the last one shown).
fn open_view(app: &AppHandle, view: Option<String>) {
    if let Some(w) = app.get_webview_window("main") {
        if let Some(v) = view {
            let _ = w.emit("shield://view", v);
        }
        dock_icon(app, true);
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    *app.state::<Shared>().want_view.lock().unwrap() = view;
    show_main(app);
}

/// macOS: a Dock icon and the Cmd+Tab entry only while a window is open.
fn dock_icon(_app: &AppHandle, _on: bool) {
    #[cfg(target_os = "macos")]
    {
        use tauri::ActivationPolicy::{Accessory, Regular};
        let _ = _app.set_activation_policy(if _on { Regular } else { Accessory });
    }
}

/// macOS keyboard shortcuts come from the menu bar. Cmd+Q closes the
/// windows but keeps the menu bar icon: without it there would be no
/// notifications and no Pause dialog.
#[cfg(target_os = "macos")]
fn mac_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    use tauri::menu::Submenu;
    let close = MenuItem::with_id(app, "close-windows", "Close Windows (Keeps Watching)", true, Some("Cmd+Q"))?;
    let shield = Submenu::with_items(
        app,
        "AgentV Shield",
        true,
        &[&PredefinedMenuItem::hide(app, None)?, &PredefinedMenuItem::hide_others(app, None)?, &PredefinedMenuItem::separator(app)?, &close],
    )?;
    let edit = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let window = Submenu::with_items(app, "Window", true, &[&PredefinedMenuItem::minimize(app, None)?, &PredefinedMenuItem::close_window(app, None)?])?;
    Menu::with_items(app, &[&shield, &edit, &window])
}

fn show_main(app: &AppHandle) {
    dock_icon(app, true);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    // Created on demand and destroyed on close, so an idle tray runs no
    // WebView2 processes (~300 MB when a hidden window is kept alive).
    let built = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("AgentV Shield")
        .inner_size(1100.0, 740.0)
        .min_inner_size(760.0, 480.0)
        .center()
        .focused(true)
        .build();
    if let Err(e) = built {
        eprintln!("main window: {e}");
    }
}

fn open_pause(app: &AppHandle) {
    dock_icon(app, true);
    if let Some(w) = app.get_webview_window("pause") {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let built = WebviewWindowBuilder::new(app, "pause", WebviewUrl::App("pause.html".into()))
        .title("AgentV Shield — action paused")
        .inner_size(600.0, 540.0)
        .resizable(false)
        .always_on_top(true)
        .center()
        .focused(true)
        .build();
    if let Err(e) = built {
        eprintln!("pause window: {e}");
    }
}

// ------------------------------------------------------------ live stream

fn set_tooltip(app: &AppHandle, text: &str) {
    if let Some(t) = app.tray_by_id("main") {
        let _ = t.set_tooltip(Some(text));
    }
}

/// Native notification for Warn events, at most one every 8 s (extra ones
/// are summarised in the next), so a burst never floods the desktop.
fn notify(app: &AppHandle, ev: &Value) {
    let state = app.state::<Shared>();
    let now = Instant::now();
    let mut last = state.last_notify.lock().unwrap();
    if let Some(t) = *last {
        if now.duration_since(t) < Duration::from_secs(8) {
            *state.suppressed.lock().unwrap() += 1;
            return;
        }
    }
    *last = Some(now);
    let extra = std::mem::take(&mut *state.suppressed.lock().unwrap());
    let rule = ev["rule_ids"][0].as_str().unwrap_or("rule"); // for the log only
    let explain = ev["hits"][0]["explain"].as_str().unwrap_or("");
    let agent = agent_name(ev["agent"]["name"].as_str().unwrap_or("agent"));
    let mut body = format!("{agent}: {explain}");
    if extra > 0 {
        body.push_str(&format!(" (+{extra} more)"));
    }
    let shown = app.notification().builder().title("AgentV Shield warning").body(body).show();
    eprintln!("agentv-tray: notification {rule}: {}", if shown.is_ok() { "shown" } else { "failed" });
}

/// Product names for the agents users know by name.
fn agent_name(id: &str) -> &str {
    match id {
        "claude-code" => "Claude Code",
        "codex-cli" => "Codex",
        "gemini-cli" => "Gemini CLI",
        "copilot-cli" => "Copilot CLI",
        "cursor-cli" => "Cursor CLI",
        "qwen-code" => "Qwen Code",
        "cline-cli" => "Cline",
        "aider" => "Aider",
        "opencode" => "OpenCode",
        "goose" => "Goose",
        "amp" => "Amp",
        "crush" => "Crush",
        other => other,
    }
}

/// Restarts of the background service: at most MAX_STARTS in START_WINDOW,
/// and not in the first GRACE, when an update may be restarting it itself.
const GRACE: Duration = Duration::from_secs(3);
const MAX_STARTS: usize = 5;
const START_WINDOW: Duration = Duration::from_secs(600);

/// Whether to start the service now, given how long it has been gone and
/// the earlier attempts.
fn should_start(down: Duration, starts: &mut Vec<Instant>, now: Instant) -> bool {
    starts.retain(|t| now.duration_since(*t) < START_WINDOW);
    if down < GRACE || starts.len() >= MAX_STARTS {
        return false;
    }
    starts.push(now);
    true
}

fn handle(app: &AppHandle, msg: Value) {
    let _ = app.emit("shield://msg", &msg);
    match msg["type"].as_str() {
        Some("hello") => {
            if msg["pending_list"].as_array().is_some_and(|a| !a.is_empty()) {
                open_pause(app);
            }
        }
        Some("pending") => open_pause(app),
        Some("event") => {
            let ev = &msg["event"];
            let sev = ev["severity"].as_str().unwrap_or("log");
            if sev == "warn" || sev == "pause" {
                let state = app.state::<Shared>();
                let n = {
                    let mut f = state.flags_seen.lock().unwrap();
                    *f += 1;
                    *f
                };
                set_tooltip(app, &format!("AgentV Shield — watching · {n} flag(s) since start"));
                // Paused actions already have their own dialog; a refused
                // change to AgentV Shield itself never had one.
                if ev["decision"].as_str() == Some("auto_allowed") || ev["details"]["refused"].is_string() {
                    notify(app, ev);
                }
            }
        }
        _ => {}
    }
}

async fn stream_loop(app: AppHandle) {
    let mut backoff = 1u64;
    let mut starts: Vec<Instant> = Vec::new();
    let mut down_since = Instant::now();
    let mut crashed = false;
    loop {
        let state = app.state::<Shared>();
        match info(&state).await {
            Ok(i) => {
                let a = app.clone();
                let res = daemon::stream(&i, move |m| {
                    let st = a.state::<Shared>();
                    let mut c = st.connected.lock().unwrap();
                    if !*c {
                        *c = true;
                        *st.start_error.lock().unwrap() = None;
                        let _ = a.emit("shield://conn", true);
                        set_tooltip(&a, "AgentV Shield — watching");
                    }
                    drop(c);
                    handle(&a, m);
                })
                .await;
                if let Err(e) = res {
                    eprintln!("stream: {e}");
                }
                // Token or endpoint may have changed (daemon reinstalled).
                *state.info.lock().unwrap() = None;
            }
            Err(e) => eprintln!("daemon info: {e}"),
        }
        let was = std::mem::replace(&mut *state.connected.lock().unwrap(), false);
        if was {
            backoff = 1;
            down_since = Instant::now();
            crashed = true;
        }
        let _ = app.emit("shield://conn", false);
        set_tooltip(&app, "AgentV Shield — not running: agents are not watched");
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(10);
        if should_start(down_since.elapsed(), &mut starts, Instant::now()) {
            let r = tauri::async_runtime::spawn_blocking(start_service).await.unwrap_or_else(|e| Err(e.to_string()));
            eprintln!("agentv-tray: started the background service: {r:?}");
            if r.is_ok() && std::mem::take(&mut crashed) {
                let _ = app
                    .notification()
                    .builder()
                    .title("AgentV Shield restarted")
                    .body("It had stopped unexpectedly. Agents are being watched again.")
                    .show();
            }
            let e = r.err();
            *state.start_error.lock().unwrap() = e.clone();
            let _ = app.emit("shield://start-error", e);
            backoff = 1;
        }
    }
}

/// Stops the background service, then this app, so nothing restarts it.
fn stop_all(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Shared>();
        if let Ok(i) = info(&state).await {
            let body = serde_json::json!({"reason": "stopped from the tray"});
            if let Err(e) = daemon::request(&i, "POST", "/v1/shutdown", Some(&body)).await {
                eprintln!("agentv-tray: stop: {e}");
            }
        }
        app.exit(0);
    });
}

// ------------------------------------------------------------ app

pub fn run() {
    let app = tauri::Builder::default()
        // A second launch (autostart plus a manual start, or `--show`)
        // focuses this instance instead of adding another tray icon.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            // `agentv update` replaces the program, then restarts it.
            if argv.iter().any(|a| a == "--quit") {
                app.exit(0);
                return;
            }
            // Started again by login or an installer: nothing to show.
            if argv.iter().any(|a| a == "--show") || argv.len() < 2 {
                open_view(app, view_arg(&argv));
            }
        }))
        .plugin(tauri_plugin_notification::init())
        .manage(Shared::default())
        .invoke_handler(tauri::generate_handler![
            api_get,
            api_send,
            ca_action,
            claude_code,
            connection,
            start_daemon,
            start_error,
            start_view
        ])
        .on_window_event(|w, e| {
            if matches!(e, tauri::WindowEvent::Destroyed) && w.app_handle().webview_windows().keys().all(|l| l == w.label()) {
                dock_icon(w.app_handle(), false);
            }
        })
        .setup(|app| {
            if std::env::args().any(|a| a == "--quit") {
                app.handle().exit(0); // none was running
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                app.set_menu(mac_menu(app.handle())?)?;
                app.on_menu_event(|app, e| {
                    if e.id.as_ref() == "close-windows" {
                        for w in app.webview_windows().values() {
                            let _ = w.close();
                        }
                    }
                });
            }
            let open = MenuItem::with_id(app, "open", "Open AgentV Shield", true, None::<&str>)?;
            let activity = MenuItem::with_id(app, "view:activity", "Activity", true, None::<&str>)?;
            let sessions = MenuItem::with_id(app, "view:sessions", "Sessions", true, None::<&str>)?;
            let settings = MenuItem::with_id(app, "view:settings", "Settings", true, None::<&str>)?;
            let pending = MenuItem::with_id(app, "pending", "Show paused actions", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "Hide this icon (keeps watching)", true, None::<&str>)?;
            let stop = MenuItem::with_id(app, "stop", "Stop AgentV Shield until next login", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &sep, &activity, &sessions, &settings, &pending, &sep2, &quit, &stop])?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().cloned().expect("app icon"))
                .tooltip("AgentV Shield — connecting…")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "open" => show_main(app),
                    "pending" => open_pause(app),
                    "quit" => app.exit(0),
                    "stop" => stop_all(app.clone()),
                    id => {
                        if let Some(v) = id.strip_prefix("view:") {
                            open_view(app, Some(v.to_string()));
                        }
                    }
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;
            tauri::async_runtime::spawn(stream_loop(app.handle().clone()));
            let args: Vec<String> = std::env::args().collect();
            if args.iter().any(|a| a == "--show") {
                open_view(app.handle(), view_arg(&args));
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building AgentV Shield");
    app.run(|_app, e| match e {
        // Last window closed: stay in the tray. Explicit Quit passes a code.
        RunEvent::ExitRequested { code: None, api, .. } => api.prevent_exit(),
        // macOS: opened again from Finder, Launchpad or the Dock.
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { has_visible_windows: false, .. } => show_main(_app),
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_restarts_are_limited() {
        let t0 = Instant::now();
        let mut s = Vec::new();
        assert!(!should_start(Duration::from_secs(1), &mut s, t0), "an update restarts it itself");
        for i in 0..MAX_STARTS {
            assert!(should_start(GRACE, &mut s, t0 + Duration::from_secs(i as u64)));
        }
        assert!(!should_start(GRACE, &mut s, t0 + Duration::from_secs(60)), "a crash loop must end");
        assert!(should_start(GRACE, &mut s, t0 + START_WINDOW + Duration::from_secs(60)));
    }
}
