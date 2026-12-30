//! Zero-shell-concatenation `ShellArgv`, `PrivilegeTransport` trait, 3-class idempotency,
//! 4-tier timeout policy, dynamic `resolve_active_user()`, `MockTransport`, and
//! feature-gated `libadb` adapter (`#[cfg(feature = "native-tls-adb")]`).

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::package_id::PackageId;
use crate::{AdbError, CommandIdempotency, CommandOutput, PrivilegeChannel, check_cancelled};

/// Boxed `Send` future alias keeping `PrivilegeTransport` object-safe (`&dyn PrivilegeTransport`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 2-second liveness ping timeout preventing `HELPER_DOWN` false-green states.
pub const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// Four-tier timeout policy matching DiLinkOpt §4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeoutTier {
    /// Fast read-only probe (`5s`).
    ReadOnly5s,
    /// Standard write / `appops` / `settings` (`30s`).
    WriteStandard30s,
    /// Package manager enable/disable/uninstall (`60s`).
    PackageOp60s,
    /// Parked AOT `dex2oat` compile (`180s`).
    AotCompile180s,
}

impl TimeoutTier {
    /// Returns the concrete `Duration` for this timeout tier.
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        match self {
            Self::ReadOnly5s => Duration::from_secs(5),
            Self::WriteStandard30s => Duration::from_secs(30),
            Self::PackageOp60s => Duration::from_secs(60),
            Self::AotCompile180s => Duration::from_secs(180),
        }
    }
}

/// Validated structured command argv — zero shell string concatenation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellArgv {
    args: Vec<String>,
}

impl ShellArgv {
    /// Validates and constructs an arbitrary safe argv slice (rejects control chars & shell metachars).
    pub fn from_safe_args(argv: &[&str]) -> Result<Self, AdbError> {
        if argv.is_empty() {
            return Err(AdbError::PolicyRejected("empty argv".to_owned()));
        }
        let mut args = Vec::with_capacity(argv.len());
        for &arg in argv {
            if arg.is_empty() {
                return Err(AdbError::PolicyRejected("empty argument in argv".to_owned()));
            }
            if arg.bytes().any(|b| {
                matches!(
                    b,
                    b'\0' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'$' | b'`' | b'>' | b'<'
                )
            }) {
                return Err(AdbError::PolicyRejected(format!(
                    "argument rejected by zero-shell-injection policy: {arg}"
                )));
            }
            args.push(arg.to_owned());
        }
        Ok(Self { args })
    }

    /// `am get-current-user` — dynamically queries active Android user (`0`, `10`, etc.).
    #[must_use]
    pub fn get_current_user() -> Self {
        Self {
            args: vec!["am".to_owned(), "get-current-user".to_owned()],
        }
    }

    /// `echo dilinkopt_pong` — 2s liveness ping.
    #[must_use]
    pub fn ping() -> Self {
        Self {
            args: vec!["echo".to_owned(), "dilinkopt_pong".to_owned()],
        }
    }

    /// `am force-stop --user <uid> <pkg>`.
    #[must_use]
    pub fn force_stop(active_uid: u32, pkg: &PackageId) -> Self {
        Self {
            args: vec![
                "am".to_owned(),
                "force-stop".to_owned(),
                "--user".to_owned(),
                active_uid.to_string(),
                pkg.as_str().to_owned(),
            ],
        }
    }

    /// `pm disable-user --user <uid> <pkg>` (Tier A lossless disable).
    #[must_use]
    pub fn disable_user(active_uid: u32, pkg: &PackageId) -> Self {
        Self {
            args: vec![
                "pm".to_owned(),
                "disable-user".to_owned(),
                "--user".to_owned(),
                active_uid.to_string(),
                pkg.as_str().to_owned(),
            ],
        }
    }

    /// `pm enable --user <uid> <pkg>`.
    #[must_use]
    pub fn enable(active_uid: u32, pkg: &PackageId) -> Self {
        Self {
            args: vec![
                "pm".to_owned(),
                "enable".to_owned(),
                "--user".to_owned(),
                active_uid.to_string(),
                pkg.as_str().to_owned(),
            ],
        }
    }

    /// `pm uninstall --user <uid> <pkg>` (Tier B system-update rollback; WriteOnceOnly).
    #[must_use]
    pub fn uninstall_for_user(active_uid: u32, pkg: &PackageId) -> Self {
        Self {
            args: vec![
                "pm".to_owned(),
                "uninstall".to_owned(),
                "--user".to_owned(),
                active_uid.to_string(),
                pkg.as_str().to_owned(),
            ],
        }
    }

    /// `cmd appops set --user <uid> <pkg> <op> <mode>`.
    pub fn appops_set(
        active_uid: u32,
        pkg: &PackageId,
        op: &str,
        mode: &str,
    ) -> Result<Self, AdbError> {
        let uid_str = active_uid.to_string();
        Self::from_safe_args(&["cmd", "appops", "set", "--user", &uid_str, pkg.as_str(), op, mode])
    }

    /// `cmd package compile -m <mode> -f <pkg>` (WriteOnceOnly, 180s timeout).
    pub fn aot_compile(pkg: &PackageId, mode: &str) -> Result<Self, AdbError> {
        if mode != "speed-profile" && mode != "speed" && mode != "reset" {
            return Err(AdbError::PolicyRejected(format!(
                "unsupported AOT compile mode: {mode}"
            )));
        }
        if mode == "reset" {
            Self::from_safe_args(&["cmd", "package", "compile", "--reset", pkg.as_str()])
        } else {
            Self::from_safe_args(&["cmd", "package", "compile", "-m", mode, "-f", pkg.as_str()])
        }
    }

    /// `dumpsys <service> [extra_args...]` (ReadOnlyRetryable, 5s timeout).
    pub fn dumpsys(service: &str, extra_args: &[&str]) -> Result<Self, AdbError> {
        let mut raw = Vec::with_capacity(extra_args.len().saturating_add(2));
        raw.push("dumpsys");
        raw.push(service);
        raw.extend_from_slice(extra_args);
        Self::from_safe_args(&raw)
    }

    /// Returns borrowed `&str` slice view for transport execution.
    #[must_use]
    pub fn as_str_vec(&self) -> Vec<&str> {
        self.args.iter().map(String::as_str).collect()
    }

    /// Classifies this structured command into the 3-class idempotency model.
    #[must_use]
    pub fn classify_idempotency(&self) -> CommandIdempotency {
        let slices = self.as_str_vec();
        classify_argv_idempotency(&slices)
    }

    /// Selects the 4-tier timeout policy matching this command.
    #[must_use]
    pub fn timeout_tier(&self) -> TimeoutTier {
        let slices = self.as_str_vec();
        classify_argv_timeout(&slices)
    }
}

/// Classifies raw argv into `ReadOnlyRetryable`, `WriteIdempotent`, or `WriteOnceOnly`.
#[must_use]
pub fn classify_argv_idempotency(argv: &[&str]) -> CommandIdempotency {
    let bin = argv.first().copied().unwrap_or("");
    let sub = argv.get(1).copied().unwrap_or("");
    let sub2 = argv.get(2).copied().unwrap_or("");

    match (bin, sub, sub2) {
        ("echo" | "getprop" | "getenforce" | "df" | "dumpsys", _, _) => {
            CommandIdempotency::ReadOnlyRetryable
        }
        ("am", "get-current-user" | "get-standby-bucket", _) => {
            CommandIdempotency::ReadOnlyRetryable
        }
        ("pm", "list" | "path" | "dump", _) => CommandIdempotency::ReadOnlyRetryable,
        ("settings", "get" | "list", _) => CommandIdempotency::ReadOnlyRetryable,

        ("am", "force-stop" | "set-standby-bucket", _) => CommandIdempotency::WriteIdempotent,
        ("pm", "disable-user" | "enable", _) => CommandIdempotency::WriteIdempotent,
        ("cmd", "appops", "set") => CommandIdempotency::WriteIdempotent,
        ("settings", "put" | "delete", _) => CommandIdempotency::WriteIdempotent,
        ("wm", "density", _) => CommandIdempotency::WriteIdempotent,

        // All destructive, install/uninstall, AOT compile, and unknown commands fail safe as WriteOnceOnly.
        _ => CommandIdempotency::WriteOnceOnly,
    }
}

/// Selects the 4-tier timeout (`5s / 30s / 60s / 180s`) for raw argv.
#[must_use]
pub fn classify_argv_timeout(argv: &[&str]) -> TimeoutTier {
    let bin = argv.first().copied().unwrap_or("");
    let sub = argv.get(1).copied().unwrap_or("");
    let sub2 = argv.get(2).copied().unwrap_or("");

    if bin == "cmd" && sub == "package" && sub2 == "compile" {
        return TimeoutTier::AotCompile180s;
    }
    if bin == "pm" && matches!(sub, "disable-user" | "enable" | "uninstall" | "install") {
        return TimeoutTier::PackageOp60s;
    }
    match classify_argv_idempotency(argv) {
        CommandIdempotency::ReadOnlyRetryable => TimeoutTier::ReadOnly5s,
        CommandIdempotency::WriteIdempotent => TimeoutTier::WriteStandard30s,
        CommandIdempotency::WriteOnceOnly => TimeoutTier::PackageOp60s,
    }
}

/// Maximum number of retries permitted for each idempotency class.
#[must_use]
pub const fn max_retries_for(class: CommandIdempotency) -> usize {
    match class {
        CommandIdempotency::ReadOnlyRetryable => 2,
        CommandIdempotency::WriteIdempotent => 1,
        CommandIdempotency::WriteOnceOnly => 0,
    }
}

/// Structured, zero-shell-concatenation privilege transport abstraction.
pub trait PrivilegeTransport: Send + Sync {
    /// Returns the active privilege channel kind.
    fn channel(&self) -> PrivilegeChannel;

    /// Executes a structured argv with a hard execution timeout.
    fn exec<'a>(
        &'a self,
        argv: &'a [&'a str],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<CommandOutput, AdbError>>;

    /// Performs a 2-second end-to-end liveness heartbeat (`echo dilinkopt_pong`).
    fn ping(&self) -> BoxFuture<'_, Result<(), AdbError>> {
        Box::pin(async move {
            let out = self.exec(&["echo", "dilinkopt_pong"], PING_TIMEOUT).await?;
            if out.exit_code == 0 && out.stdout.contains("dilinkopt_pong") {
                Ok(())
            } else {
                Err(AdbError::Disconnected(format!(
                    "ping failed with exit_code={}",
                    out.exit_code
                )))
            }
        })
    }
}

/// Executes a [`ShellArgv`] through `transport` enforcing cooperative cancellation,
/// 4-tier timeout selection, and 3-class idempotency retry policy.
pub async fn execute_with_policy(
    transport: &dyn PrivilegeTransport,
    cmd: &ShellArgv,
    cancel: &CancellationToken,
) -> Result<CommandOutput, AdbError> {
    check_cancelled(cancel)?;
    let slices = cmd.as_str_vec();
    let class = cmd.classify_idempotency();
    let timeout = cmd.timeout_tier().as_duration();
    let max_retries = max_retries_for(class);

    let mut attempt = 0usize;
    loop {
        check_cancelled(cancel)?;
        match transport.exec(&slices, timeout).await {
            Ok(out) => return Ok(out),
            Err(err) => {
                let transient = matches!(
                    err,
                    AdbError::Timeout(_) | AdbError::Disconnected(_) | AdbError::Io(_)
                );
                if !transient || attempt >= max_retries {
                    return Err(err);
                }
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

/// Dynamically resolves the active Android user ID via `am get-current-user`.
///
/// Never hardcodes `0` — properly supports both standard `user 0` and Android 14
/// multi-user head-unit profiles such as `user 10`.
pub async fn resolve_active_user(
    transport: &dyn PrivilegeTransport,
    cancel: &CancellationToken,
) -> Result<u32, AdbError> {
    let out = execute_with_policy(transport, &ShellArgv::get_current_user(), cancel).await?;
    if out.exit_code != 0 {
        return Err(AdbError::PolicyRejected(format!(
            "am get-current-user exited with {}: {}",
            out.exit_code,
            out.stderr.trim()
        )));
    }
    let token = out
        .stdout
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        })
        .unwrap_or("");
    token.parse::<u32>().map_err(|_| {
        AdbError::PolicyRejected(format!(
            "unparseable active_uid from am get-current-user: `{token}`"
        ))
    })
}

/// Recorded invocation captured by [`MockTransport`] for deterministic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCommand {
    pub argv: Vec<String>,
    pub timeout: Duration,
}

/// Deterministic mock [`PrivilegeTransport`] for unit and integration testing.
#[derive(Debug)]
pub struct MockTransport {
    channel: PrivilegeChannel,
    queue: Mutex<VecDeque<Result<CommandOutput, AdbError>>>,
    recorded: Mutex<Vec<RecordedCommand>>,
}

impl MockTransport {
    /// Creates an empty mock transport for `channel`.
    #[must_use]
    pub fn new(channel: PrivilegeChannel) -> Self {
        Self {
            channel,
            queue: Mutex::new(VecDeque::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    /// Enqueues a scripted result to be returned by the next `exec` call.
    pub fn push_result(&self, res: Result<CommandOutput, AdbError>) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(res);
        }
    }

    /// Enqueues a successful stdout response (`exit_code = 0`).
    pub fn push_ok(&self, stdout: impl Into<String>) {
        self.push_result(Ok(CommandOutput {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }));
    }

    /// Returns all executed commands and timeouts in call order.
    #[must_use]
    pub fn recorded_commands(&self) -> Vec<RecordedCommand> {
        self.recorded
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl PrivilegeTransport for MockTransport {
    fn channel(&self) -> PrivilegeChannel {
        self.channel
    }

    fn exec<'a>(
        &'a self,
        argv: &'a [&'a str],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<CommandOutput, AdbError>> {
        let owned_argv: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        Box::pin(async move {
            if let Ok(mut rec) = self.recorded.lock() {
                rec.push(RecordedCommand {
                    argv: owned_argv,
                    timeout,
                });
            }
            let next = self.queue.lock().ok().and_then(|mut q| q.pop_front());
            match next {
                Some(res) => res,
                None => Err(AdbError::Disconnected(
                    "MockTransport response queue exhausted".to_owned(),
                )),
            }
        })
    }
}

/// Optional `libadb 0.10.0` transport adapter strictly gated behind `feature = "native-tls-adb"`.
#[cfg(feature = "native-tls-adb")]
pub mod libadb_adapter {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use libadb::auth::Authenticator;
    use libadb::shell::v2;
    use libadb::{Connection, ConnectionConfig, Feature, HostBanner, TokioTcp};
    use tokio::net::TcpStream;
    use tokio::sync::Mutex;

    use super::{BoxFuture, PrivilegeTransport};
    use crate::{AdbError, CommandOutput, PrivilegeChannel};

    /// Shell-escapes each argument with POSIX single-quoting so `argv` never executes shell metacharacters.
    #[must_use]
    pub fn format_posix_quoted_argv(argv: &[&str]) -> String {
        let mut out = String::new();
        for (idx, arg) in argv.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push('\'');
            for ch in arg.chars() {
                if ch == '\'' {
                    out.push_str("'\\''");
                } else {
                    out.push(ch);
                }
            }
            out.push('\'');
        }
        out
    }

    /// `PrivilegeTransport` implementation backed by `libadb 0.10.0` over TCP `shell,v2`.
    pub struct LibAdbTransport {
        conn: Arc<Mutex<Connection<TokioTcp>>>,
    }

    impl LibAdbTransport {
        /// Connects to an ADB daemon over TCP using the caller-provided `Authenticator`.
        pub async fn connect_tcp<A>(addr: SocketAddr, auth: A) -> Result<Self, AdbError>
        where
            A: Authenticator,
        {
            let tcp = TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            let transport = TokioTcp::new(tcp);
            let conn = Connection::connect(
                transport,
                auth,
                HostBanner::Features(&[Feature::ShellV2]),
                ConnectionConfig::new(),
            )
            .await
            .map_err(|e| AdbError::Disconnected(format!("libadb connect failed: {e}")))?;
            Ok(Self {
                conn: Arc::new(Mutex::new(conn)),
            })
        }
    }

    impl PrivilegeTransport for LibAdbTransport {
        fn channel(&self) -> PrivilegeChannel {
            PrivilegeChannel::LibAdbUid2000
        }

        fn exec<'a>(
            &'a self,
            argv: &'a [&'a str],
            timeout: Duration,
        ) -> BoxFuture<'a, Result<CommandOutput, AdbError>> {
            let cmdline = format_posix_quoted_argv(argv);
            let conn = Arc::clone(&self.conn);
            Box::pin(async move {
                let run = async {
                    let mut guard = conn.lock().await;
                    let mut rx = vec![0u8; 64 * 1024];
                    let out = v2::exec(&mut *guard, &cmdline, &mut rx)
                        .await
                        .map_err(|e| AdbError::Disconnected(format!("libadb shell v2 error: {e}")))?;
                    Ok(CommandOutput {
                        exit_code: i32::from(out.exit_code),
                        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                    })
                };
                tokio::time::timeout(timeout, run)
                    .await
                    .map_err(|_| {
                        AdbError::Timeout(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX))
                    })?
            })
        }
    }
}
