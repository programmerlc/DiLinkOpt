//! Unified structured errors, driving safety lock, RAII transaction guard, and cooperative cancel handle.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

/// Legacy compatibility core error preserved for `dilinkopt-ffi` callers.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("operation blocked while driving lock is active")]
    DrivingLockActive,
    #[error("audit error: {0}")]
    Audit(#[from] dilinkopt_audit::AuditError),
    #[error("cleaner error: {0}")]
    Cleaner(#[from] dilinkopt_cleaner::CleanerError),
    #[error("diagnostics error: {0}")]
    Diag(#[from] dilinkopt_diag::DiagError),
    #[error("storage error: {0}")]
    Storage(#[from] dilinkopt_storage::StorageError),
    #[error("adb transport error: {0}")]
    Adb(#[from] dilinkopt_adb::AdbError),
    #[error("lan server error: {0}")]
    Lan(#[from] dilinkopt_lan::LanError),
    #[error("ring log error: {0}")]
    Log(#[from] dilinkopt_log::LogError),
    #[error("archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Unified structured engine error carrying `{ code, user_msg_zh, tech_detail, retryable }`
/// across every variant for clean UniFFI & CLI presentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum EngineError {
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    DrivingLockActive {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    Cancelled {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    RedlineLocked {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    PolicyRejected {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    ValidationFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    ThermalGateBlocked {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    TransportUnavailable {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    TransportFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    StorageFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    IntegrityFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    NotFound {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    Internal {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
}

impl EngineError {
    /// Creates a standardized fail-closed driving-lock error.
    #[must_use]
    pub fn driving_lock_active(op_name: &str) -> Self {
        Self::DrivingLockActive {
            code: "E_DRIVING_LOCK_ACTIVE".to_owned(),
            user_msg_zh: "行车只读防误触锁已开启，请安全驻车挂 P 挡并解锁后再执行修改操作。"
                .to_owned(),
            tech_detail: format!("write operation `{op_name}` blocked while driving_lock == true"),
            retryable: true,
        }
    }

    /// Creates a cooperative cancellation error.
    #[must_use]
    pub fn cancelled(op_name: &str) -> Self {
        Self::Cancelled {
            code: "E_CANCELLED".to_owned(),
            user_msg_zh: "操作已由用户或页面切换取消。".to_owned(),
            tech_detail: format!("operation `{op_name}` cancelled via CancelHandle"),
            retryable: true,
        }
    }

    /// Creates a BYD-Redline 3-Lock rejection error.
    #[must_use]
    pub fn redline_locked(package_name: &str, detail: impl Into<String>) -> Self {
        Self::RedlineLocked {
            code: "E_BYD_REDLINE_LOCKED".to_owned(),
            user_msg_zh: format!(
                "车控核心组件（{package_name}）已物理上锁，禁止修改以保障空调/360/仪表安全。"
            ),
            tech_detail: detail.into(),
            retryable: false,
        }
    }

    /// Creates a safety-policy rejection error (e.g. DPI bounds, Tier B non-updated user app).
    #[must_use]
    pub fn policy_rejected(
        code: impl Into<String>,
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
    ) -> Self {
        Self::PolicyRejected {
            code: code.into(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable: false,
        }
    }

    /// Creates a parameter/input validation failure.
    #[must_use]
    pub fn validation_failed(
        code: impl Into<String>,
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
    ) -> Self {
        Self::ValidationFailed {
            code: code.into(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable: false,
        }
    }

    /// Creates a thermal or storage headroom gate block for AOT compilation.
    #[must_use]
    pub fn thermal_gate_blocked(
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
    ) -> Self {
        Self::ThermalGateBlocked {
            code: "E_THERMAL_OR_SPACE_GATE".to_owned(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable: true,
        }
    }

    /// Creates a missing privileged transport error.
    #[must_use]
    pub fn transport_unavailable(op_name: &str) -> Self {
        Self::TransportUnavailable {
            code: "E_PRIVILEGE_UNAVAILABLE".to_owned(),
            user_msg_zh: "当前处于零权限只读模式，请先连接 Shizuku 或无线 ADB 后再执行此操作。"
                .to_owned(),
            tech_detail: format!("privileged transport not attached for `{op_name}`"),
            retryable: true,
        }
    }

    /// Creates a cryptographic/integrity verification failure.
    #[must_use]
    pub fn integrity_failed(
        code: impl Into<String>,
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
    ) -> Self {
        Self::IntegrityFailed {
            code: code.into(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable: false,
        }
    }

    /// Creates a not-found error.
    #[must_use]
    pub fn not_found(user_msg_zh: impl Into<String>, tech_detail: impl Into<String>) -> Self {
        Self::NotFound {
            code: "E_NOT_FOUND".to_owned(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable: false,
        }
    }

    /// Creates a generic internal error.
    #[must_use]
    pub fn internal(
        code: impl Into<String>,
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self::Internal {
            code: code.into(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable,
        }
    }

    /// Returns the machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::DrivingLockActive { code, .. }
            | Self::Cancelled { code, .. }
            | Self::RedlineLocked { code, .. }
            | Self::PolicyRejected { code, .. }
            | Self::ValidationFailed { code, .. }
            | Self::ThermalGateBlocked { code, .. }
            | Self::TransportUnavailable { code, .. }
            | Self::TransportFailed { code, .. }
            | Self::StorageFailed { code, .. }
            | Self::IntegrityFailed { code, .. }
            | Self::NotFound { code, .. }
            | Self::Internal { code, .. } => code,
        }
    }

    /// Returns the plain-Chinese user-facing message.
    #[must_use]
    pub fn user_msg_zh(&self) -> &str {
        match self {
            Self::DrivingLockActive { user_msg_zh, .. }
            | Self::Cancelled { user_msg_zh, .. }
            | Self::RedlineLocked { user_msg_zh, .. }
            | Self::PolicyRejected { user_msg_zh, .. }
            | Self::ValidationFailed { user_msg_zh, .. }
            | Self::ThermalGateBlocked { user_msg_zh, .. }
            | Self::TransportUnavailable { user_msg_zh, .. }
            | Self::TransportFailed { user_msg_zh, .. }
            | Self::StorageFailed { user_msg_zh, .. }
            | Self::IntegrityFailed { user_msg_zh, .. }
            | Self::NotFound { user_msg_zh, .. }
            | Self::Internal { user_msg_zh, .. } => user_msg_zh,
        }
    }

    /// Returns the underlying technical detail string for Geek mode / logs.
    #[must_use]
    pub fn tech_detail(&self) -> &str {
        match self {
            Self::DrivingLockActive { tech_detail, .. }
            | Self::Cancelled { tech_detail, .. }
            | Self::RedlineLocked { tech_detail, .. }
            | Self::PolicyRejected { tech_detail, .. }
            | Self::ValidationFailed { tech_detail, .. }
            | Self::ThermalGateBlocked { tech_detail, .. }
            | Self::TransportUnavailable { tech_detail, .. }
            | Self::TransportFailed { tech_detail, .. }
            | Self::StorageFailed { tech_detail, .. }
            | Self::IntegrityFailed { tech_detail, .. }
            | Self::NotFound { tech_detail, .. }
            | Self::Internal { tech_detail, .. } => tech_detail,
        }
    }

    /// Returns whether retrying the operation later may succeed.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        match self {
            Self::DrivingLockActive { retryable, .. }
            | Self::Cancelled { retryable, .. }
            | Self::RedlineLocked { retryable, .. }
            | Self::PolicyRejected { retryable, .. }
            | Self::ValidationFailed { retryable, .. }
            | Self::ThermalGateBlocked { retryable, .. }
            | Self::TransportUnavailable { retryable, .. }
            | Self::TransportFailed { retryable, .. }
            | Self::StorageFailed { retryable, .. }
            | Self::IntegrityFailed { retryable, .. }
            | Self::NotFound { retryable, .. }
            | Self::Internal { retryable, .. } => *retryable,
        }
    }

    /// Returns `true` when this error is `DrivingLockActive`.
    #[must_use]
    pub const fn is_driving_lock_active(&self) -> bool {
        matches!(self, Self::DrivingLockActive { .. })
    }
}

impl From<dilinkopt_adb::AdbError> for EngineError {
    fn from(err: dilinkopt_adb::AdbError) -> Self {
        match err {
            dilinkopt_adb::AdbError::Cancelled => Self::cancelled("adb_transport"),
            dilinkopt_adb::AdbError::PolicyRejected(detail) => Self::PolicyRejected {
                code: "E_ADB_POLICY_REJECTED".to_owned(),
                user_msg_zh: "命令未通过安全白名单校验，已拦截执行。".to_owned(),
                tech_detail: detail,
                retryable: false,
            },
            dilinkopt_adb::AdbError::Timeout(ms) => Self::TransportFailed {
                code: "E_ADB_TIMEOUT".to_owned(),
                user_msg_zh: "车机特权通道响应超时，请稍后重试。".to_owned(),
                tech_detail: format!("command timed out after {ms} ms"),
                retryable: true,
            },
            dilinkopt_adb::AdbError::Disconnected(detail) => Self::TransportFailed {
                code: "E_ADB_DISCONNECTED".to_owned(),
                user_msg_zh: "Shizuku / ADB 特权通道已断开，请重新激活后重试。".to_owned(),
                tech_detail: detail,
                retryable: true,
            },
            dilinkopt_adb::AdbError::Io(e) => Self::TransportFailed {
                code: "E_ADB_IO".to_owned(),
                user_msg_zh: "特权通道 I/O 通信失败。".to_owned(),
                tech_detail: e.to_string(),
                retryable: true,
            },
        }
    }
}

impl From<dilinkopt_storage::StorageError> for EngineError {
    fn from(err: dilinkopt_storage::StorageError) -> Self {
        match err {
            dilinkopt_storage::StorageError::NotFound(detail) => {
                Self::not_found("未找到对应的本地记录或快照。", detail)
            }
            dilinkopt_storage::StorageError::IntegrityViolation(detail) => {
                Self::integrity_failed(
                    "E_STORAGE_INTEGRITY",
                    "本地账本或回滚文件完整性校验失败，请检查是否被修改。",
                    detail,
                )
            }
            other => Self::StorageFailed {
                code: "E_STORAGE_FAILED".to_owned(),
                user_msg_zh: "本地持久化账本读写失败，请检查剩余存储空间。".to_owned(),
                tech_detail: other.to_string(),
                retryable: true,
            },
        }
    }
}

impl From<dilinkopt_audit::AuditError> for EngineError {
    fn from(err: dilinkopt_audit::AuditError) -> Self {
        Self::ValidationFailed {
            code: "E_AUDIT_FAILED".to_owned(),
            user_msg_zh: "软件包安全审计或规则校验失败。".to_owned(),
            tech_detail: err.to_string(),
            retryable: false,
        }
    }
}

impl From<dilinkopt_cleaner::CleanerError> for EngineError {
    fn from(err: dilinkopt_cleaner::CleanerError) -> Self {
        Self::PolicyRejected {
            code: "E_CLEANER_FAILED".to_owned(),
            user_msg_zh: "存储扫描或清理受保护策略拦截。".to_owned(),
            tech_detail: err.to_string(),
            retryable: false,
        }
    }
}

impl From<dilinkopt_diag::DiagError> for EngineError {
    fn from(err: dilinkopt_diag::DiagError) -> Self {
        Self::Internal {
            code: "E_DIAG_FAILED".to_owned(),
            user_msg_zh: "车机诊断数据采集或组装失败。".to_owned(),
            tech_detail: err.to_string(),
            retryable: true,
        }
    }
}

impl From<dilinkopt_lan::LanError> for EngineError {
    fn from(err: dilinkopt_lan::LanError) -> Self {
        Self::TransportFailed {
            code: "E_LAN_FAILED".to_owned(),
            user_msg_zh: "局域网扫码投递服务启动或通信失败。".to_owned(),
            tech_detail: err.to_string(),
            retryable: true,
        }
    }
}

impl From<dilinkopt_log::LogError> for EngineError {
    fn from(err: dilinkopt_log::LogError) -> Self {
        Self::StorageFailed {
            code: "E_LOG_FAILED".to_owned(),
            user_msg_zh: "环形日志读写失败。".to_owned(),
            tech_detail: err.to_string(),
            retryable: true,
        }
    }
}

impl From<zip::result::ZipError> for EngineError {
    fn from(err: zip::result::ZipError) -> Self {
        Self::Internal {
            code: "E_ZIP_FAILED".to_owned(),
            user_msg_zh: "黑匣子压缩包封装失败。".to_owned(),
            tech_detail: err.to_string(),
            retryable: true,
        }
    }
}

impl From<std::io::Error> for EngineError {
    fn from(err: std::io::Error) -> Self {
        Self::StorageFailed {
            code: "E_IO_FAILED".to_owned(),
            user_msg_zh: "文件读写失败，请检查存储权限与剩余空间。".to_owned(),
            tech_detail: err.to_string(),
            retryable: true,
        }
    }
}

impl From<serde_json::Error> for EngineError {
    fn from(err: serde_json::Error) -> Self {
        Self::ValidationFailed {
            code: "E_JSON_INVALID".to_owned(),
            user_msg_zh: "JSON 配置格式解析失败。".to_owned(),
            tech_detail: err.to_string(),
            retryable: false,
        }
    }
}

/// Cooperative cancellation handle wrapping `tokio_util::sync::CancellationToken`.
#[derive(Debug, Clone, Default)]
pub struct CancelHandle(CancellationToken);

impl CancelHandle {
    /// Creates a new active cancellation handle.
    #[must_use]
    pub fn new() -> Self {
        Self(CancellationToken::new())
    }

    /// Wraps an existing `CancellationToken`.
    #[must_use]
    pub const fn from_token(token: CancellationToken) -> Self {
        Self(token)
    }

    /// Cancels all operations observing this handle or its children.
    pub fn cancel(&self) {
        self.0.cancel();
    }

    /// Returns whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }

    /// Returns a child handle that cancels when the parent cancels.
    #[must_use]
    pub fn child(&self) -> Self {
        Self(self.0.child_token())
    }

    /// Borrows the underlying `CancellationToken`.
    #[must_use]
    pub const fn token(&self) -> &CancellationToken {
        &self.0
    }

    /// Fails immediately with [`EngineError::Cancelled`] if cancelled.
    pub fn check(&self, op_name: &str) -> Result<(), EngineError> {
        if self.is_cancelled() {
            Err(EngineError::cancelled(op_name))
        } else {
            Ok(())
        }
    }
}

/// Non-AAOS driving safety interlock shared across all privileged mutations.
#[derive(Debug, Default)]
pub struct DrivingLock {
    active: AtomicBool,
}

impl DrivingLock {
    /// Creates a new interlock initialized to the specified state.
    #[must_use]
    pub const fn new(locked: bool) -> Self {
        Self {
            active: AtomicBool::new(locked),
        }
    }

    /// Updates driving lock status atomically.
    pub fn set_locked(&self, locked: bool) {
        self.active.store(locked, Ordering::SeqCst);
    }

    /// Returns whether mutating operations are currently blocked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Guard helper returning `Err(CoreError::DrivingLockActive)` when locked.
    pub fn ensure_parked(&self) -> Result<(), CoreError> {
        if self.is_locked() {
            Err(CoreError::DrivingLockActive)
        } else {
            Ok(())
        }
    }
}

/// RAII drop guard tracking active in-flight transactions & DPI watchdog sessions
/// so Android `onStop()` never unbinds `UserService` during 360° AVM preemption (§4.3).
#[derive(Debug)]
pub struct TransactionGuard {
    counter: Arc<AtomicUsize>,
}

impl TransactionGuard {
    /// Increments `counter` and returns an RAII guard that decrements it on `Drop`.
    #[must_use]
    pub fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self { counter }
    }
}

impl Drop for TransactionGuard {
    fn drop(&mut self) {
        // Guard against any theoretical underflow with compare_exchange loop.
        let _ = self
            .counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |prev| {
                Some(prev.saturating_sub(1))
            });
    }
}
