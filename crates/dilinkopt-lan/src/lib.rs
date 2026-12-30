//! On-demand LAN transfer & offline single-page web console (`hyper 1.x` + `fast_qr` SVG + `if-addrs`).
//!
//! Strictly ephemeral: starts only while the LAN transfer view is open and drops
//! immediately on exit (`0 MB` background footprint).

pub mod server;

use std::net::IpAddr;

use dilinkopt_log::LogModule;
use fast_qr::convert::svg::SvgBuilder;
use fast_qr::qr::QRBuilder;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use server::{
    DEFAULT_MAX_UPLOAD_BYTES, FileChunkBody, LanServerConfig, LanServerHandle,
    SELF_UPGRADE_PACKAGE_TAG, UploadedFileInfo, is_self_upgrade_filename,
    new_ephemeral_pin_6digit, start_lan_server,
};

/// Logging module tag for LAN transfer operations.
pub const LOG_MODULE: LogModule = LogModule::Lan;

/// Default idle timeout in seconds anchored to boot time.
pub const DEFAULT_LAN_IDLE_TIMEOUT_SECS: u64 = 300;
/// Streaming upload chunk cap in bytes (4 MiB).
pub const MAX_STREAM_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Active ephemeral LAN session descriptor rendered as QR + 6-digit PIN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanSessionInfo {
    pub bind_url: String,
    pub pin_6digit: String,
    pub qr_svg: String,
}

/// Errors produced by the ephemeral LAN server.
#[derive(Debug, Error)]
pub enum LanError {
    #[error("network interface discovery failed: {0}")]
    InterfaceDiscovery(String),
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("QR generation error: {0}")]
    Qr(String),
}

/// Renders an inline SVG QR code for a LAN transfer URL.
pub fn render_qr_svg(url: &str) -> Result<String, LanError> {
    let qr = QRBuilder::new(url)
        .build()
        .map_err(|err| LanError::Qr(err.to_string()))?;
    Ok(SvgBuilder::default().to_str(&qr))
}

/// Discovers non-loopback IPv4 interface addresses for binding the ephemeral server.
pub fn discover_lan_ipv4_addrs() -> Result<Vec<IpAddr>, LanError> {
    let ifaces = if_addrs::get_if_addrs()
        .map_err(|err| LanError::InterfaceDiscovery(err.to_string()))?;
    Ok(ifaces
        .into_iter()
        .map(|iface| iface.ip())
        .filter(|ip| ip.is_ipv4() && !ip.is_loopback())
        .collect())
}

/// Generates a fresh 128-bit+ ephemeral session token hash for URL authentication.
#[must_use]
pub fn new_ephemeral_token_hex() -> String {
    let id = Uuid::now_v7();
    let mut hasher = Sha256::new();
    hasher.update(id.as_bytes());
    hex::encode(hasher.finalize())
}

/// Builds a small UTF-8 HTTP body payload for control-plane responses.
#[must_use]
pub fn text_body(payload: impl Into<Bytes>) -> Full<Bytes> {
    Full::new(payload.into())
}

/// Creates the shared Tokio executor used by `hyper-util` HTTP/1.1 connections.
#[must_use]
pub fn new_http_executor() -> TokioExecutor {
    TokioExecutor::new()
}

/// Returns whether the LAN server shutdown token has been triggered.
#[must_use]
pub fn is_shutdown_requested(cancel: &CancellationToken) -> bool {
    cancel.is_cancelled()
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn raw_http(
        addr: SocketAddr,
        request_bytes: &[u8],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(request_bytes).await?;
        stream.flush().await?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    #[tokio::test]
    async fn lan_server_qr_auth_streaming_upload_download_traversal_and_shutdown()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let inbox = tmp.path().join("inbox");
        let exports = tmp.path().join("exports");
        std::fs::create_dir_all(&exports)?;
        std::fs::write(exports.join("rollback.txt"), "wm density reset\n")?;
        // Secret file outside export_dir to ensure traversal cannot escape
        std::fs::write(tmp.path().join("secret.txt"), "TOP_SECRET")?;

        let mut cfg = LanServerConfig::new(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            inbox.clone(),
            exports,
        );
        cfg.max_upload_bytes = 2 * 1024 * 1024; // 2 MiB test cap
        cfg.idle_timeout = Duration::from_secs(60);

        let cancel = CancellationToken::new();
        let handle = start_lan_server(cfg, cancel.clone()).await?;
        let addr = handle.local_addr();
        let info = handle.session_info().clone();
        let token = handle.token().to_owned();
        let pin = info.pin_6digit.clone();

        // 1. SVG QR generation & 6-digit PIN format
        assert!(info.qr_svg.contains("<svg"));
        assert!(info.qr_svg.contains("</svg>"));
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));

        // 2. GET / responsive Chinese HTML page
        let index_resp = raw_http(
            addr,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await?;
        assert!(index_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(index_resp.contains("DiLinkOpt"));
        assert!(index_resp.contains("rollback.txt"));

        // 3. PIN rejection (401 Unauthorized)
        let bad_pin_req = format!(
            "POST /upload?token={token}&pin=000000&filename=test.apk HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nTEST"
        );
        let bad_pin_resp = raw_http(addr, bad_pin_req.as_bytes()).await?;
        assert!(bad_pin_resp.starts_with("HTTP/1.1 401"));

        // 4. Streaming upload + self-upgrade io.dilinkopt.car detection
        let payload = vec![b'A'; 128 * 1024]; // 128 KiB streaming body
        let mut upload_req = format!(
            "POST /upload?token={token}&pin={pin}&filename=io.dilinkopt.car-v1.1.0.apk HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        upload_req.extend_from_slice(&payload);
        let upload_resp = raw_http(addr, &upload_req).await?;
        assert!(upload_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(upload_resp.contains("\"is_self_upgrade_apk\":true"));

        let uploaded = handle.uploaded_files();
        assert_eq!(uploaded.len(), 1);
        assert_eq!(
            uploaded.first().map(|u| u.size_bytes),
            Some(128 * 1024)
        );
        assert_eq!(
            uploaded.first().map(|u| u.is_self_upgrade_apk),
            Some(true)
        );
        assert!(inbox.join("io.dilinkopt.car-v1.1.0.apk").exists());

        // 5. Hard max_upload_bytes cap (413 Payload Too Large)
        let oversized = vec![b'X'; 2 * 1024 * 1024 + 64];
        let mut over_req = format!(
            "POST /upload?token={token}&pin={pin}&filename=huge.apk HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            oversized.len()
        )
        .into_bytes();
        over_req.extend_from_slice(&oversized);
        let over_resp = raw_http(addr, &over_req).await?;
        assert!(over_resp.starts_with("HTTP/1.1 413"));
        assert!(!inbox.join("huge.apk").exists());

        // 6. Legitimate file download
        let dl_req = format!(
            "GET /download/rollback.txt?token={token}&pin={pin} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        let dl_resp = raw_http(addr, dl_req.as_bytes()).await?;
        assert!(dl_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(dl_resp.contains("wm density reset"));

        // 7. Path traversal rejections (raw `..` and percent-encoded `%2e%2e%2f`)
        for attack in ["../secret.txt", "%2e%2e%2fsecret.txt", "..%5csecret.txt"] {
            let trav_req = format!(
                "GET /download/{attack}?token={token}&pin={pin} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            let trav_resp = raw_http(addr, trav_req.as_bytes()).await?;
            assert!(
                trav_resp.starts_with("HTTP/1.1 403") || trav_resp.starts_with("HTTP/1.1 400"),
                "traversal `{attack}` was not rejected: {trav_resp}"
            );
            assert!(!trav_resp.contains("TOP_SECRET"));
        }

        // 8. Immediate port release on cancellation
        handle.stop_and_wait().await?;
        assert!(is_shutdown_requested(&cancel));
        assert!(TcpStream::connect(addr).await.is_err());

        Ok(())
    }

    #[tokio::test]
    async fn lan_server_auto_shuts_down_on_idle_timeout() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mut cfg = LanServerConfig::new(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            tmp.path().join("inbox"),
            tmp.path().join("exports"),
        );
        cfg.idle_timeout = Duration::from_millis(80);
        let cancel = CancellationToken::new();
        let handle = start_lan_server(cfg, cancel.clone()).await?;
        let addr = handle.local_addr();

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(is_shutdown_requested(&cancel));
        handle.stop_and_wait().await?;
        assert!(TcpStream::connect(addr).await.is_err());
        Ok(())
    }
}
