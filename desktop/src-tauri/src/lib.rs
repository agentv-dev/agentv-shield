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
            "PUT" => path == "/v1/settings" || (path.starts_with("/v1/rules/") && path.ends_with("/mode")),
            "DELETE" => path.starts_with("/v1/allowlist/"),
            _ => false,
        };
    if !ok {
        return Err(format!("not allowed: {method} {path}"));
    }
    let i = info(&state).await?;
    daemon::request(&i, &method, &path, Some(&body)).await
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
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    *app.state::<Shared>().want_view.lock().unwrap() = view;
    show_main(app);
}

fn show_main(app: &AppHandle) {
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
    let rule = ev["rule_ids"][0].as_str().unwrap_or("rule");
    let explain = ev["hits"][0]["explain"].as_str().unwrap_or("");
    let agent = ev["agent"]["name"].as_str().unwrap_or("agent");
    let mut body = format!("{agent}: {explain}");
    if extra > 0 {
        body.push_str(&format!(" (+{extra} more)"));
    }
    let shown = app.notification().builder().title(format!("AgentV Shield · {rule}")).body(body).show();
    eprintln!("agentv-tray: notification {rule}: {}", if shown.is_ok() { "shown" } else { "failed" });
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
                // Paused actions already have their own dialog.
                if ev["decision"].as_str() == Some("auto_allowed") {
                    notify(app, ev);
                }
            }
        }
        _ => {}
    }
}

async fn stream_loop(app: AppHandle) {
    let mut backoff = 1u64;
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
        }
        let _ = app.emit("shield://conn", false);
        set_tooltip(&app, "AgentV Shield — daemon not running");
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(10);
    }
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
        .invoke_handler(tauri::generate_handler![api_get, api_send, ca_action, connection, start_view])
        .setup(|app| {
            if std::env::args().any(|a| a == "--quit") {
                app.handle().exit(0); // none was running
                return Ok(());
            }
            let open = MenuItem::with_id(app, "open", "Open AgentV Shield", true, None::<&str>)?;
            let activity = MenuItem::with_id(app, "view:activity", "Activity", true, None::<&str>)?;
            let sessions = MenuItem::with_id(app, "view:sessions", "Sessions", true, None::<&str>)?;
            let settings = MenuItem::with_id(app, "view:settings", "Settings", true, None::<&str>)?;
            let pending = MenuItem::with_id(app, "pending", "Show paused actions", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "Quit tray app (daemon keeps running)", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &sep, &activity, &sessions, &settings, &pending, &sep2, &quit])?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().cloned().expect("app icon"))
                .tooltip("AgentV Shield — connecting…")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "open" => show_main(app),
                    "pending" => open_pause(app),
                    "quit" => app.exit(0),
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
    app.run(|_app, e| {
        if let RunEvent::ExitRequested { code, api, .. } = e {
            // Last window closed: stay in the tray. Explicit Quit passes a code.
            if code.is_none() {
                api.prevent_exit();
            }
        }
    });
}
