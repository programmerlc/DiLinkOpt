//! Embedded ephemeral HTTP/1.1 QR LAN Drop-Box & Web Console (`hyper 1.x`).
//!
//! - Ephemeral 128-bit+ session token & 6-digit PIN authentication (constant-time comparison).
//! - `GET /`: responsive Chinese mobile upload/download page.
//! - `POST /upload?token=...&pin=...`: frame-by-frame streaming directly to disk (`< 4 MiB` RAM)
//!   with hard `max_upload_bytes` cap and automatic `io.dilinkopt.car` self-upgrade detection.
//! - `GET /download/<name>?token=...&pin=...`: strict path-traversal rejection + 64 KiB chunked streaming.
//! - Instant graceful shutdown via `CancellationToken` + idle timeout (0 MB background).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Either, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    DEFAULT_LAN_IDLE_TIMEOUT_SECS, LanError, LanSessionInfo, discover_lan_ipv4_addrs,
    new_ephemeral_token_hex, render_qr_svg, text_body,
};

/// Chunk size used for streaming file downloads (64 KiB, well under `< 4 MiB` RAM cap).
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
/// Default hard upload size cap (256 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Self-upgrade package identifier detected on uploaded APKs.
pub const SELF_UPGRADE_PACKAGE_TAG: &str = "io.dilinkopt.car";

type RespBody = Either<Full<Bytes>, FileChunkBody>;

/// Streaming `hyper::body::Body` reading an on-disk file in 64 KiB chunks.
pub struct FileChunkBody {
    file: File,
    buf_size: usize,
    done: bool,
}

impl FileChunkBody {
    fn new(file: File) -> Self {
        Self {
            file,
            buf_size: DOWNLOAD_CHUNK_BYTES,
            done: false,
        }
    }
}

impl Body for FileChunkBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        let mut chunk = vec![0u8; self.buf_size];
        match self.file.read(&mut chunk) {
            Ok(0) => {
                self.done = true;
                Poll::Ready(None)
            }
            Ok(n) => {
                chunk.truncate(n);
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk)))))
            }
            Err(err) => {
                self.done = true;
                Poll::Ready(Some(Err(err)))
            }
        }
    }
}

/// Configuration for the ephemeral LAN Drop-Box HTTP server.
#[derive(Debug, Clone)]
pub struct LanServerConfig {
    pub bind_addr: SocketAddr,
    pub inbox_dir: PathBuf,
    pub export_dir: PathBuf,
    pub max_upload_bytes: u64,
    pub idle_timeout: Duration,
    pub advertised_host: Option<String>,
}

impl LanServerConfig {
    /// Creates a config with safe defaults (`256 MiB` upload cap, `300s` idle timeout).
    #[must_use]
    pub fn new(bind_addr: SocketAddr, inbox_dir: PathBuf, export_dir: PathBuf) -> Self {
        Self {
            bind_addr,
            inbox_dir,
            export_dir,
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
            idle_timeout: Duration::from_secs(DEFAULT_LAN_IDLE_TIMEOUT_SECS),
            advertised_host: None,
        }
    }
}

/// Metadata recorded for each completed file upload to the inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedFileInfo {
    pub filename: String,
    pub saved_path: PathBuf,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub is_self_upgrade_apk: bool,
}

struct ServerState {
    token: String,
    pin_6digit: String,
    inbox_dir: PathBuf,
    export_dir: PathBuf,
    max_upload_bytes: u64,
    uploads: Mutex<Vec<UploadedFileInfo>>,
    activity: Notify,
}

/// Handle to a running ephemeral LAN Drop-Box server.
pub struct LanServerHandle {
    session_info: LanSessionInfo,
    local_addr: SocketAddr,
    token: String,
    cancel: CancellationToken,
    state: Arc<ServerState>,
    join_handle: JoinHandle<()>,
}

impl LanServerHandle {
    /// Returns the QR SVG, bind URL, and 6-digit PIN for UI display.
    #[must_use]
    pub const fn session_info(&self) -> &LanSessionInfo {
        &self.session_info
    }

    /// Returns the actual bound socket address (useful when binding `:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the ephemeral session token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Returns the shared cancellation token controlling shutdown.
    #[must_use]
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Snapshot of files successfully uploaded during this session.
    #[must_use]
    pub fn uploaded_files(&self) -> Vec<UploadedFileInfo> {
        self.state
            .uploads
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Requests immediate graceful shutdown, releasing the bound port.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Triggers shutdown and awaits full teardown of the accept loop so the port is immediately free.
    pub async fn stop_and_wait(self) -> Result<(), LanError> {
        self.cancel.cancel();
        let _ = self.join_handle.await;
        Ok(())
    }
}

/// Generates a fresh 6-digit numeric PIN (`000000`..=`999999`) from UUIDv7 + SHA-256.
#[must_use]
pub fn new_ephemeral_pin_6digit() -> String {
    let id = Uuid::now_v7();
    let mut hasher = Sha256::new();
    hasher.update(b"dilinkopt-lan-pin:");
    hasher.update(id.as_bytes());
    let digest = hasher.finalize();
    let b0 = u32::from(digest.first().copied().unwrap_or(0));
    let b1 = u32::from(digest.get(1).copied().unwrap_or(0));
    let b2 = u32::from(digest.get(2).copied().unwrap_or(0));
    let b3 = u32::from(digest.get(3).copied().unwrap_or(0));
    let raw = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    let pin = raw % 1_000_000;
    format!("{pin:06}")
}

/// Detects whether an uploaded filename corresponds to a DiLinkOpt self-upgrade APK (`io.dilinkopt.car`).
#[must_use]
pub fn is_self_upgrade_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.contains(SELF_UPGRADE_PACKAGE_TAG) && lower.ends_with(".apk")
}

/// Starts the ephemeral QR LAN Drop-Box HTTP/1.1 server.
pub async fn start_lan_server(
    config: LanServerConfig,
    cancel: CancellationToken,
) -> Result<LanServerHandle, LanError> {
    fs::create_dir_all(&config.inbox_dir)?;
    fs::create_dir_all(&config.export_dir)?;

    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let host_str = if let Some(h) = config.advertised_host {
        h
    } else if local_addr.ip().is_unspecified() {
        discover_lan_ipv4_addrs()
            .ok()
            .and_then(|v| v.into_iter().next())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .to_string()
    } else {
        local_addr.ip().to_string()
    };

    let token = new_ephemeral_token_hex();
    let pin_6digit = new_ephemeral_pin_6digit();
    let bind_url = format!("http://{}:{}/?token={}", host_str, local_addr.port(), token);
    let qr_svg = render_qr_svg(&bind_url)?;

    let session_info = LanSessionInfo {
        bind_url,
        pin_6digit: pin_6digit.clone(),
        qr_svg,
    };

    let state = Arc::new(ServerState {
        token: token.clone(),
        pin_6digit,
        inbox_dir: config.inbox_dir,
        export_dir: config.export_dir,
        max_upload_bytes: config.max_upload_bytes,
        uploads: Mutex::new(Vec::new()),
        activity: Notify::new(),
    });

    let idle_timeout = config.idle_timeout;
    let loop_cancel = cancel.clone();
    let loop_state = Arc::clone(&state);

    let join_handle = tokio::spawn(async move {
        let mut active_conns: Vec<JoinHandle<()>> = Vec::new();
        let idle_sleep = tokio::time::sleep(idle_timeout);
        tokio::pin!(idle_sleep);

        loop {
            tokio::select! {
                () = loop_cancel.cancelled() => {
                    break;
                }
                () = &mut idle_sleep => {
                    loop_cancel.cancel();
                    break;
                }
                () = loop_state.activity.notified() => {
                    if let Some(next_deadline) = tokio::time::Instant::now().checked_add(idle_timeout) {
                        idle_sleep.as_mut().reset(next_deadline);
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            if let Some(next_deadline) = tokio::time::Instant::now().checked_add(idle_timeout) {
                                idle_sleep.as_mut().reset(next_deadline);
                            }
                            let io = TokioIo::new(stream);
                            let conn_state = Arc::clone(&loop_state);
                            let conn_cancel = loop_cancel.clone();
                            let h = tokio::spawn(async move {
                                let svc = service_fn(move |req| {
                                    let st = Arc::clone(&conn_state);
                                    async move { Ok::<_, std::convert::Infallible>(handle_request(req, st).await) }
                                });
                                let mut builder = http1::Builder::new();
                                builder.keep_alive(false);
                                builder.half_close(true);
                                let conn = builder.serve_connection(io, svc);
                                tokio::pin!(conn);
                                tokio::select! {
                                    _ = conn.as_mut() => {}
                                    () = conn_cancel.cancelled() => {
                                        conn.as_mut().graceful_shutdown();
                                    }
                                }
                            });
                            active_conns.retain(|t| !t.is_finished());
                            active_conns.push(h);
                        }
                        Err(_) => {
                            if loop_cancel.is_cancelled() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Explicitly drop listener before waiting briefly on active connections so the port frees immediately.
        drop(listener);
        for h in active_conns {
            h.abort();
        }
    });

    Ok(LanServerHandle {
        session_info,
        local_addr,
        token,
        cancel,
        state,
        join_handle,
    })
}

async fn handle_request(req: Request<Incoming>, state: Arc<ServerState>) -> Response<RespBody> {
    state.activity.notify_one();

    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path();
    let query = uri.query().unwrap_or("");

    match (method, path) {
        (Method::GET, "/") => handle_index(&state),
        (Method::POST, "/upload") => handle_upload(req, &state, query).await,
        (Method::GET, p) if p.starts_with("/download/") => {
            let raw_name = p.strip_prefix("/download/").unwrap_or("");
            handle_download(&state, raw_name, query)
        }
        _ => plain_response(StatusCode::NOT_FOUND, "404 Not Found"),
    }
}

fn handle_index(state: &ServerState) -> Response<RespBody> {
    let mut export_links = String::new();
    if let Ok(entries) = fs::read_dir(&state.export_dir) {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let is_file = e.file_type().ok().map(|ft| ft.is_file()).unwrap_or(false);
                if is_file {
                    e.file_name().into_string().ok()
                } else {
                    None
                }
            })
            .collect();
        names.sort();
        for name in names {
            let safe_html = html_escape(&name);
            export_links.push_str(&format!(
                "<li><a class=\"dl\" data-name=\"{safe_html}\" href=\"#\">{safe_html}</a></li>"
            ));
        }
    }
    if export_links.is_empty() {
        export_links.push_str("<li>暂无可下载的报告或 rollback.txt</li>");
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DiLinkOpt 宋享清风 · 局域网扫码投递盒</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0d1014;color:#f2f5f8;margin:0;padding:16px}}
.card{{background:#151a21;border:1px solid #26303d;border-radius:12px;padding:16px;margin-bottom:16px}}
h1{{font-size:20px;margin:0 0 12px;color:#22d3ee}}
h2{{font-size:16px;margin:0 0 10px}}
input,button{{width:100%;box-sizing:border-box;padding:12px;margin:6px 0;border-radius:8px;font-size:16px}}
input{{background:#0d1014;color:#f2f5f8;border:1px solid #334155}}
button{{background:#0ea5a8;color:#041014;font-weight:700;border:none;cursor:pointer}}
ul{{padding-left:18px}}
a{{color:#22d3ee}}
#status{{font-size:14px;margin-top:8px;color:#a7f3d0}}
</style>
</head>
<body>
<h1>DiLinkOpt 宋享清风 · 车机扫码快传</h1>
<div class="card">
<h2>1. 输入车机 6 位配对 PIN</h2>
<input id="pin" type="text" inputmode="numeric" maxlength="6" placeholder="请输入车机屏幕显示的 6 位 PIN 码">
</div>
<div class="card">
<h2>2. 上传安装包到车机（支持 .apk / .apks / .xapk / 自升级包）</h2>
<input id="file" type="file">
<button id="uploadBtn" type="button">流式上传至车机</button>
<div id="status"></div>
</div>
<div class="card">
<h2>3. 下载车机导出文件（rollback.txt / 车机报告 / 黑匣子）</h2>
<ul id="exports">{export_links}</ul>
</div>
<script>
const params = new URLSearchParams(location.search);
const token = params.get('token') || '';
document.getElementById('uploadBtn').onclick = async () => {{
  const pin = document.getElementById('pin').value.trim();
  const f = document.getElementById('file').files[0];
  const st = document.getElementById('status');
  if (!pin || !f) {{ st.textContent = '请先填写 6 位 PIN 并选择文件'; return; }}
  st.textContent = '正在流式上传...';
  const res = await fetch('/upload?token=' + encodeURIComponent(token) + '&pin=' + encodeURIComponent(pin) + '&filename=' + encodeURIComponent(f.name), {{
    method: 'POST', body: f
  }});
  st.textContent = res.ok ? ('上传成功: ' + await res.text()) : ('上传失败 (' + res.status + '): ' + await res.text());
}};
document.querySelectorAll('a.dl').forEach(a => {{
  a.onclick = (e) => {{
    e.preventDefault();
    const pin = document.getElementById('pin').value.trim();
    if (!pin) {{ alert('请先输入 6 位 PIN'); return; }}
    location.href = '/download/' + encodeURIComponent(a.dataset.name) + '?token=' + encodeURIComponent(token) + '&pin=' + encodeURIComponent(pin);
  }};
}});
</script>
</body>
</html>"#
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Either::Left(text_body(html)))
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error"))
}

async fn handle_upload(
    req: Request<Incoming>,
    state: &ServerState,
    query: &str,
) -> Response<RespBody> {
    if !verify_auth(state, query) {
        return plain_response(StatusCode::UNAUTHORIZED, "401 Unauthorized: invalid token or PIN");
    }

    let header_filename = req
        .headers()
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let query_filename = query_param(query, "filename").map(|v| percent_decode(&v));
    let raw_name = query_filename
        .or(header_filename)
        .unwrap_or_else(|| format!("upload-{}.bin", Uuid::now_v7()));

    let Some(clean_name) = sanitize_single_filename(&raw_name) else {
        return plain_response(StatusCode::BAD_REQUEST, "400 Bad Request: invalid filename");
    };

    let tmp_name = format!(".tmp-{}.part", Uuid::now_v7());
    let tmp_path = state.inbox_dir.join(&tmp_name);
    let final_path = state.inbox_dir.join(&clean_name);

    let mut file = match File::create(&tmp_path) {
        Ok(f) => f,
        Err(err) => {
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to create inbox file: {err}"),
            );
        }
    };

    let mut body = req.into_body();
    let mut hasher = Sha256::new();
    let mut total_written: u64 = 0;

    while let Some(frame_res) = body.frame().await {
        state.activity.notify_one();
        let frame = match frame_res {
            Ok(f) => f,
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return plain_response(
                    StatusCode::BAD_REQUEST,
                    &format!("body stream error: {err}"),
                );
            }
        };
        if let Some(chunk) = frame.data_ref() {
            let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            total_written = total_written.saturating_add(chunk_len);
            if total_written > state.max_upload_bytes {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return plain_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "413 Payload Too Large: upload exceeded hard cap",
                );
            }
            if let Err(err) = file.write_all(chunk) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return plain_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("disk write error: {err}"),
                );
            }
            hasher.update(chunk);
        }
    }

    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return plain_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("disk sync error: {err}"),
        );
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return plain_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("atomic rename failed: {err}"),
        );
    }

    let sha256_hex = hex::encode(hasher.finalize());
    let is_self_upgrade_apk = is_self_upgrade_filename(&clean_name);
    let info = UploadedFileInfo {
        filename: clean_name,
        saved_path: final_path,
        size_bytes: total_written,
        sha256_hex,
        is_self_upgrade_apk,
    };

    if let Ok(mut guard) = state.uploads.lock() {
        guard.push(info.clone());
    }

    match serde_json::to_string(&info) {
        Ok(json) => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Either::Left(text_body(json)))
            .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")),
        Err(_) => plain_response(StatusCode::INTERNAL_SERVER_ERROR, "json serialize error"),
    }
}

fn handle_download(state: &ServerState, raw_name: &str, query: &str) -> Response<RespBody> {
    if !verify_auth(state, query) {
        return plain_response(StatusCode::UNAUTHORIZED, "401 Unauthorized: invalid token or PIN");
    }

    // Reject raw or percent-encoded path traversal before touching the filesystem.
    if raw_name.is_empty()
        || raw_name.contains("..")
        || raw_name.contains('/')
        || raw_name.contains('\\')
        || raw_name.contains('\0')
    {
        return plain_response(StatusCode::FORBIDDEN, "403 Forbidden: path traversal rejected");
    }

    let decoded = percent_decode(raw_name);
    let Some(safe_name) = sanitize_single_filename(&decoded) else {
        return plain_response(StatusCode::FORBIDDEN, "403 Forbidden: path traversal rejected");
    };

    let candidate = state.export_dir.join(&safe_name);
    let Ok(canon_root) = fs::canonicalize(&state.export_dir) else {
        return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "export dir unavailable");
    };
    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return plain_response(StatusCode::NOT_FOUND, "404 Not Found");
    };
    if !canon_file.starts_with(&canon_root) {
        return plain_response(StatusCode::FORBIDDEN, "403 Forbidden: path outside export root");
    }

    let file = match File::open(&canon_file) {
        Ok(f) => f,
        Err(_) => return plain_response(StatusCode::NOT_FOUND, "404 Not Found"),
    };

    let content_type = guess_content_type(&safe_name);
    let disp = format!("attachment; filename=\"{safe_name}\"");

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_DISPOSITION, disp)
        .body(Either::Right(FileChunkBody::new(file)))
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error"))
}

fn plain_response(status: StatusCode, msg: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Either::Left(text_body(msg.to_owned())))
        .unwrap_or_else(|_| Response::new(Either::Left(text_body("error"))))
}

fn verify_auth(state: &ServerState, query: &str) -> bool {
    let Some(tok) = query_param(query, "token") else {
        return false;
    };
    let Some(pin) = query_param(query, "pin") else {
        return false;
    };
    let tok_dec = percent_decode(&tok);
    let pin_dec = percent_decode(&pin);
    ct_eq(tok_dec.as_bytes(), state.token.as_bytes())
        && ct_eq(pin_dec.as_bytes(), state.pin_6digit.as_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_owned());
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            if let (Some(&h1), Some(&h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            ) && let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2))
            {
                out.push((v1 << 4) | v2);
                i = i.saturating_add(3);
                continue;
            }
        } else if b == b'+' {
            out.push(b' ');
            i = i.saturating_add(1);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Ensures `name` is strictly a single safe filename component with zero path separators or traversal.
pub(crate) fn sanitize_single_filename(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains("..")
        || trimmed.starts_with('.')
    {
        return None;
    }
    let path = Path::new(trimmed);
    let mut comps = path.components();
    let first = comps.next()?;
    if comps.next().is_some() {
        return None;
    }
    match first {
        Component::Normal(os) => os.to_str().map(ToOwned::to_owned),
        _ => None,
    }
}

fn guess_content_type(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".txt") || lower.ends_with(".log") || lower.ends_with(".jsonl") {
        "text/plain; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if lower.ends_with(".csv") {
        "text/csv; charset=utf-8"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else {
        "application/octet-stream"
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
