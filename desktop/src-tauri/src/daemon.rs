//! Minimal client for agentvd's admin API over the per-user named pipe
//! (Windows) or Unix socket. Requests are HTTP/1.0 so responses are
//! delimited by connection close (no chunked decoding needed), and the
//! stream endpoint is newline-delimited JSON.

use serde_json::Value;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Where and how to reach the daemon (from `agentv ui-info`).
#[derive(Clone, Debug)]
pub struct Info {
    pub endpoint: String,
    pub token: String,
}

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

#[cfg(windows)]
async fn connect(ep: &str) -> io::Result<Box<dyn Conn>> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    for _ in 0..100 {
        match ClientOptions::new().open(ep) {
            Ok(c) => {
                use std::os::windows::io::AsRawHandle;
                // Only send the admin token to a pipe served by our own user.
                verify_server(c.as_raw_handle() as _)?;
                return Ok(Box::new(c));
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(20)).await
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "daemon pipe busy"))
}

/// Checks that the process serving the pipe runs as the current user, so a
/// pipe created first by another account can never receive the token.
#[cfg(windows)]
fn verify_server(pipe: windows_sys::Win32::Foundation::HANDLE) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }
    // Returns the user SID bytes of a process's token (copied into a buffer).
    fn user_sid(process: HANDLE) -> io::Result<Vec<u8>> {
        let mut tok: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut tok) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let tok = Owned(tok);
        let mut len = 0u32;
        unsafe { GetTokenInformation(tok.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        let mut buf = vec![0u8; len as usize];
        if unsafe { GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let server = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if server.0.is_null() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "cannot check who serves the AgentV Shield pipe"));
    }
    let theirs = user_sid(server.0)?;
    let mine = user_sid(unsafe { GetCurrentProcess() })?;
    let same = unsafe {
        let a = &*(theirs.as_ptr() as *const TOKEN_USER);
        let b = &*(mine.as_ptr() as *const TOKEN_USER);
        EqualSid(a.User.Sid, b.User.Sid) != 0
    };
    if !same {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("the AgentV Shield pipe is served by another user's process (pid {pid})")));
    }
    Ok(())
}

#[cfg(unix)]
async fn connect(ep: &str) -> io::Result<Box<dyn Conn>> {
    Ok(Box::new(tokio::net::UnixStream::connect(ep).await?))
}

fn head(info: &Info, method: &str, path: &str, len: usize) -> String {
    format!(
        "{method} {path} HTTP/1.0\r\nHost: agentvd\r\nX-AgentVShield-Admin: {}\r\nX-AgentVShield-Client: tray\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\r\n",
        info.token
    )
}

fn unreachable(e: impl std::fmt::Display) -> String {
    format!("AgentV Shield daemon is not reachable ({e}). Is agentvd running?")
}

/// One request/response.
pub async fn request(info: &Info, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
    let mut c = connect(&info.endpoint).await.map_err(unreachable)?;
    let b = body.map(|v| serde_json::to_vec(v).unwrap_or_default()).unwrap_or_default();
    c.write_all(head(info, method, path, b.len()).as_bytes()).await.map_err(unreachable)?;
    c.write_all(&b).await.map_err(unreachable)?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
        .await
        .map_err(|_| "daemon did not answer in 15 s".to_string())?
        .map_err(unreachable)?;
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed response")?;
    let status_line = String::from_utf8_lossy(&buf[..split]);
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = &buf[split + 4..];
    if status != 200 {
        return Err(format!("daemon: {} {}", status, String::from_utf8_lossy(body).trim()));
    }
    serde_json::from_slice(body).map_err(|e| format!("daemon sent invalid JSON: {e}"))
}

/// Subscribes to the live stream as a UI client and calls `on` for every
/// message until the connection ends.
pub async fn stream<F: FnMut(Value)>(info: &Info, mut on: F) -> Result<(), String> {
    let mut c = connect(&info.endpoint).await.map_err(unreachable)?;
    c.write_all(head(info, "GET", "/v1/stream?ui=1", 0).as_bytes()).await.map_err(unreachable)?;
    let mut r = BufReader::new(c);
    let mut line = String::new();
    r.read_line(&mut line).await.map_err(unreachable)?;
    if line.split_whitespace().nth(1) != Some("200") {
        return Err(format!("stream refused: {}", line.trim()));
    }
    loop {
        line.clear();
        if r.read_line(&mut line).await.map_err(unreachable)? == 0 {
            return Err("daemon closed the stream".into());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    loop {
        line.clear();
        // The daemon pings every 15 s; 45 s of silence means it is gone.
        let n = tokio::time::timeout(Duration::from_secs(45), r.read_line(&mut line))
            .await
            .map_err(|_| "stream stalled".to_string())?
            .map_err(unreachable)?;
        if n == 0 {
            return Err("daemon closed the stream".into());
        }
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            on(v);
        }
    }
}
