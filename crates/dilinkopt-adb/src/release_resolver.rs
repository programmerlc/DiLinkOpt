//! 3-Source Staggered Happy-Eyeballs Release Resolver and Obtainium JSON Exporter.
//!
//! Priority chain:
//! 1. GitHub official (`https://github.com/<owner>/<repo>`)
//! 2. User-configured `https://` mirror prefixes (ZERO hardcoded untrusted proxies!)
//! 3. Gitee official (`https://gitee.com/<owner>/<repo>`)
//!
//! Rejects fake-200 HTML proxy error pages / captive portals, cancels lower-priority
//! probes immediately when a higher-priority source succeeds, and returns rich per-source
//! diagnostics if all 3 sources fail.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::transport::BoxFuture;
use crate::{AdbError, check_cancelled};

/// User-selectable 3-source failover & concurrency policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateSourcePolicy {
    /// Default: `t=0` GitHub (2.5s) -> `t=1.2s` User Mirror (3.0s) -> `t=2.4s` Gitee (3.0s).
    StaggeredGithubFirst,
    /// Domestic 5G fast path: `t=0` User Mirror (2.5s) -> `t=1.2s` Gitee (3.0s) -> `t=2.4s` GitHub (3.0s).
    MirrorFirst5G,
    /// Strict one-by-one sequential fallback: GitHub -> User Mirror -> Gitee.
    StrictSequential,
}

/// Classification of one candidate release source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseSourceKind {
    GithubOfficial,
    UserMirror,
    GiteeOfficial,
}

/// Release repository specification across the 3-source chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRepoSpec {
    pub app_id: String,
    pub github_url: String,
    pub gitee_url: Option<String>,
    /// User-supplied HTTPS mirror prefixes only. Never hardcoded in code!
    pub user_mirror_prefixes: Vec<String>,
    pub policy: UpdateSourcePolicy,
}

/// Stagger & timeout parameters (defaults match spec §3.3: `1.2s` stagger, `2.5s` / `3.0s` timeouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaggerTimings {
    pub stagger_delay: Duration,
    pub primary_timeout: Duration,
    pub secondary_timeout: Duration,
}

impl Default for StaggerTimings {
    fn default() -> Self {
        Self {
            stagger_delay: Duration::from_millis(1200),
            primary_timeout: Duration::from_millis(2500),
            secondary_timeout: Duration::from_millis(3000),
        }
    }
}

/// Raw HTTP probe response returned by a [`SourceProber`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceProbeResponse {
    pub status_code: u16,
    pub content_type: Option<String>,
    pub body: String,
}

/// Pluggable async probe interface allowing deterministic testing of staggered failover.
pub trait SourceProber: Send + Sync {
    fn probe<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<SourceProbeResponse, String>>;
}

/// Per-source attempt diagnostic recorded during resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAttemptDiagnostic {
    pub kind: ReleaseSourceKind,
    pub url: String,
    pub ok: bool,
    pub detail: String,
    pub elapsed_ms: u64,
}

/// Successful release source resolution outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSourceResolution {
    pub winning_kind: ReleaseSourceKind,
    pub winning_url: String,
    pub mirror_prefix_used: Option<String>,
    pub response_body: String,
    pub attempts: Vec<SourceAttemptDiagnostic>,
}

/// Structured error returned when all configured release sources fail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllSourcesFailedDiagnostic {
    pub attempts: Vec<SourceAttemptDiagnostic>,
    pub recommended_actions: Vec<String>,
}

impl std::fmt::Display for AllSourcesFailedDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "all {} release sources failed: ", self.attempts.len())?;
        for (i, a) in self.attempts.iter().enumerate() {
            if i > 0 {
                write!(f, "; ")?;
            }
            write!(f, "{:?} ({}) => {}", a.kind, a.url, a.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for AllSourcesFailedDiagnostic {}

/// Strictly validates a user-configured mirror prefix (`https://` only, zero credentials/control chars).
pub fn validate_mirror_prefix(prefix: &str) -> Result<String, AdbError> {
    let trimmed = prefix.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(AdbError::PolicyRejected(format!(
            "mirror prefix must use https:// scheme: `{trimmed}`"
        )));
    };
    if rest.is_empty()
        || rest.contains('@')
        || rest.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AdbError::PolicyRejected(format!(
            "mirror prefix contains forbidden characters or empty host: `{trimmed}`"
        )));
    }
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || !host.contains('.') {
        return Err(AdbError::PolicyRejected(format!(
            "mirror prefix has invalid host: `{trimmed}`"
        )));
    }
    if trimmed.ends_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("{trimmed}/"))
    }
}

/// Validates that an HTTP probe returned a genuine `HTTP 200` JSON release payload,
/// rejecting fake-200 proxy HTML error pages and captive portal redirects.
pub fn validate_release_json_payload(resp: &SourceProbeResponse) -> Result<(), String> {
    if resp.status_code != 200 {
        return Err(format!("HTTP {}", resp.status_code));
    }
    if let Some(ct) = &resp.content_type {
        let lower_ct = ct.to_ascii_lowercase();
        if lower_ct.contains("text/html") || lower_ct.contains("application/xhtml") {
            return Err(format!("rejected HTML content-type ({ct}) on HTTP 200"));
        }
    }
    let trimmed = resp.body.trim();
    if trimmed.is_empty() {
        return Err("empty response body".to_owned());
    }
    let lower_head = trimmed
        .get(..trimmed.len().min(32))
        .unwrap_or("")
        .to_ascii_lowercase();
    if trimmed.starts_with('<')
        || lower_head.contains("<!doctype")
        || lower_head.contains("<html")
    {
        return Err("rejected fake-200 HTML proxy/captive-portal page".to_owned());
    }
    let valid_json_envelope = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if !valid_json_envelope {
        return Err("response body is not a JSON object or array".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct CandidateSource {
    priority_rank: usize,
    kind: ReleaseSourceKind,
    url: String,
    mirror_prefix: Option<String>,
    timeout: Duration,
}

fn build_candidate_chain(
    spec: &ReleaseRepoSpec,
    timings: StaggerTimings,
) -> Result<Vec<CandidateSource>, AdbError> {
    if !spec.github_url.starts_with("https://") {
        return Err(AdbError::PolicyRejected(format!(
            "github_url must use https://: `{}`",
            spec.github_url
        )));
    }
    let validated_mirrors: Vec<String> = spec
        .user_mirror_prefixes
        .iter()
        .map(|p| validate_mirror_prefix(p))
        .collect::<Result<Vec<_>, _>>()?;

    let github_cand = CandidateSource {
        priority_rank: 0,
        kind: ReleaseSourceKind::GithubOfficial,
        url: spec.github_url.clone(),
        mirror_prefix: None,
        timeout: timings.primary_timeout,
    };

    let mirror_cands: Vec<CandidateSource> = validated_mirrors
        .into_iter()
        .map(|prefix| CandidateSource {
            priority_rank: 0,
            kind: ReleaseSourceKind::UserMirror,
            url: format!("{prefix}{}", spec.github_url),
            mirror_prefix: Some(prefix),
            timeout: timings.secondary_timeout,
        })
        .collect();

    let gitee_cand = match &spec.gitee_url {
        Some(url) if !url.trim().is_empty() => {
            if !url.starts_with("https://") {
                return Err(AdbError::PolicyRejected(format!(
                    "gitee_url must use https://: `{url}`"
                )));
            }
            Some(CandidateSource {
                priority_rank: 0,
                kind: ReleaseSourceKind::GiteeOfficial,
                url: url.clone(),
                mirror_prefix: None,
                timeout: timings.secondary_timeout,
            })
        }
        _ => None,
    };

    let mut ordered = Vec::new();
    match spec.policy {
        UpdateSourcePolicy::StaggeredGithubFirst | UpdateSourcePolicy::StrictSequential => {
            ordered.push(github_cand);
            ordered.extend(mirror_cands);
            if let Some(g) = gitee_cand {
                ordered.push(g);
            }
        }
        UpdateSourcePolicy::MirrorFirst5G => {
            ordered.extend(mirror_cands);
            if let Some(g) = gitee_cand {
                ordered.push(g);
            }
            ordered.push(github_cand);
        }
    }

    for (idx, cand) in ordered.iter_mut().enumerate() {
        cand.priority_rank = idx;
        cand.timeout = if idx == 0 {
            timings.primary_timeout
        } else {
            timings.secondary_timeout
        };
    }

    Ok(ordered)
}

/// Resolves the fastest valid release source using default stagger timings (`t = 0 / 1.2s / 2.4s`).
pub async fn resolve_release_source<P: SourceProber + 'static>(
    spec: &ReleaseRepoSpec,
    prober: std::sync::Arc<P>,
    cancel: &CancellationToken,
) -> Result<ReleaseSourceResolution, Result<AllSourcesFailedDiagnostic, AdbError>> {
    resolve_release_source_with_timings(spec, prober, StaggerTimings::default(), cancel).await
}

/// Resolves the fastest valid release source with explicit stagger timings.
///
/// - On `StrictSequential`: probes sources strictly one-by-one.
/// - On `StaggeredGithubFirst` / `MirrorFirst5G`: launches source `i` at `t = i * stagger_delay`,
///   cancels lower-priority probes as soon as a valid source wins, and returns per-source
///   diagnostics if every candidate fails.
pub async fn resolve_release_source_with_timings<P: SourceProber + 'static>(
    spec: &ReleaseRepoSpec,
    prober: std::sync::Arc<P>,
    timings: StaggerTimings,
    cancel: &CancellationToken,
) -> Result<ReleaseSourceResolution, Result<AllSourcesFailedDiagnostic, AdbError>> {
    if let Err(e) = check_cancelled(cancel) {
        return Err(Err(e));
    }
    let candidates = match build_candidate_chain(spec, timings) {
        Ok(c) => c,
        Err(e) => return Err(Err(e)),
    };

    if spec.policy == UpdateSourcePolicy::StrictSequential {
        let mut attempts = Vec::with_capacity(candidates.len());
        for cand in candidates {
            if let Err(e) = check_cancelled(cancel) {
                return Err(Err(e));
            }
            let start = Instant::now();
            let child = cancel.child_token();
            let res = probe_one(prober.as_ref(), &cand, child).await;
            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            match res {
                Ok(body) => {
                    attempts.push(SourceAttemptDiagnostic {
                        kind: cand.kind,
                        url: cand.url.clone(),
                        ok: true,
                        detail: "HTTP 200 valid JSON".to_owned(),
                        elapsed_ms,
                    });
                    return Ok(ReleaseSourceResolution {
                        winning_kind: cand.kind,
                        winning_url: cand.url,
                        mirror_prefix_used: cand.mirror_prefix,
                        response_body: body,
                        attempts,
                    });
                }
                Err(reason) => {
                    attempts.push(SourceAttemptDiagnostic {
                        kind: cand.kind,
                        url: cand.url,
                        ok: false,
                        detail: reason,
                        elapsed_ms,
                    });
                }
            }
        }
        return Err(Ok(make_all_failed(attempts)));
    }

    // Staggered Happy-Eyeballs concurrency
    let group_cancel = cancel.child_token();
    let total_candidates = candidates.len();
    let (tx, mut rx) = mpsc::channel::<(CandidateSource, Result<String, String>, u64)>(
        total_candidates.max(1),
    );

    let mut handles = Vec::with_capacity(total_candidates);
    for (idx, cand) in candidates.into_iter().enumerate() {
        let p = std::sync::Arc::clone(&prober);
        let c_tok = group_cancel.child_token();
        let tx_clone = tx.clone();
        let delay = timings
            .stagger_delay
            .saturating_mul(u32::try_from(idx).unwrap_or(u32::MAX));

        handles.push(tokio::spawn(async move {
            if !delay.is_zero() {
                tokio::select! {
                    () = c_tok.cancelled() => return,
                    () = tokio::time::sleep(delay) => {}
                }
            }
            if c_tok.is_cancelled() {
                return;
            }
            let start = Instant::now();
            let outcome = probe_one(p.as_ref(), &cand, c_tok.clone()).await;
            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let _ = tx_clone.send((cand, outcome, elapsed_ms)).await;
        }));
    }
    drop(tx);

    let mut attempts = Vec::with_capacity(total_candidates);
    while let Some((cand, outcome, elapsed_ms)) = rx.recv().await {
        match outcome {
            Ok(body) => {
                // Cancel all remaining lower-priority probes immediately!
                group_cancel.cancel();
                attempts.push(SourceAttemptDiagnostic {
                    kind: cand.kind,
                    url: cand.url.clone(),
                    ok: true,
                    detail: "HTTP 200 valid JSON".to_owned(),
                    elapsed_ms,
                });
                for h in handles {
                    let _ = h.await;
                }
                return Ok(ReleaseSourceResolution {
                    winning_kind: cand.kind,
                    winning_url: cand.url,
                    mirror_prefix_used: cand.mirror_prefix,
                    response_body: body,
                    attempts,
                });
            }
            Err(reason) => {
                attempts.push(SourceAttemptDiagnostic {
                    kind: cand.kind,
                    url: cand.url,
                    ok: false,
                    detail: reason,
                    elapsed_ms,
                });
            }
        }
    }

    for h in handles {
        let _ = h.await;
    }

    if cancel.is_cancelled() {
        return Err(Err(AdbError::Cancelled));
    }

    Err(Ok(make_all_failed(attempts)))
}

async fn probe_one<P: SourceProber>(
    prober: &P,
    cand: &CandidateSource,
    cancel: CancellationToken,
) -> Result<String, String> {
    let probe_fut = prober.probe(&cand.url, cand.timeout, cancel.clone());
    let resp = tokio::select! {
        () = cancel.cancelled() => return Err("cancelled".to_owned()),
        res = tokio::time::timeout(cand.timeout, probe_fut) => {
            match res {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(format!("timeout after {} ms", cand.timeout.as_millis())),
            }
        }
    };
    validate_release_json_payload(&resp)?;
    Ok(resp.body)
}

fn make_all_failed(attempts: Vec<SourceAttemptDiagnostic>) -> AllSourcesFailedDiagnostic {
    AllSourcesFailedDiagnostic {
        attempts,
        recommended_actions: vec![
            "修改镜像配置".to_owned(),
            "改用手机扫码快传更新".to_owned(),
            "重试".to_owned(),
        ],
    }
}

// --- Obtainium JSON Exporter ---

/// Single app entry to export into an Obtainium tracking configuration JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObtainiumAppEntry {
    pub id: String,
    pub name: String,
    pub author: String,
    pub github_url: String,
    pub gitee_url: Option<String>,
    /// Verified winning source resolution used to rewrite `url`.
    pub winning_kind: ReleaseSourceKind,
    pub mirror_prefix_used: Option<String>,
    /// Custom APK regex filter (defaults to `arm64-v8a` when `None`).
    pub apk_filter_regex: Option<String>,
}

impl ObtainiumAppEntry {
    /// Computes the effective rewritten URL according to the verified winning source.
    #[must_use]
    pub fn effective_url(&self) -> String {
        match self.winning_kind {
            ReleaseSourceKind::GithubOfficial => self.github_url.clone(),
            ReleaseSourceKind::UserMirror => match &self.mirror_prefix_used {
                Some(prefix) => {
                    let norm = if prefix.ends_with('/') {
                        prefix.clone()
                    } else {
                        format!("{prefix}/")
                    };
                    format!("{norm}{}", self.github_url)
                }
                None => self.github_url.clone(),
            },
            ReleaseSourceKind::GiteeOfficial => self
                .gitee_url
                .clone()
                .unwrap_or_else(|| self.github_url.clone()),
        }
    }
}

/// Generates a valid Obtainium `apps[]` JSON configuration with `url` rewritten by the
/// verified winning source and a properly JSON-escaped `additionalSettings` string containing
/// the `arm64-v8a` `apkFilterRegEx`.
#[must_use]
pub fn export_obtainium_json(apps: &[ObtainiumAppEntry]) -> String {
    let mut out = String::from("{\"apps\":[");
    for (idx, app) in apps.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let url = app.effective_url();
        let apk_regex = app.apk_filter_regex.as_deref().unwrap_or("arm64-v8a");

        // Build inner JSON for Obtainium's stringified `additionalSettings` field
        let inner_settings = format!(
            "{{\"includePrereleases\":false,\"fallbackToOlderReleases\":true,\"filterReleaseTitlesByRegEx\":\"\",\"filterReleaseNotesByRegEx\":\"\",\"verifyLatestTag\":true,\"apkFilterRegEx\":\"{}\",\"invertRegularExpression\":false}}",
            json_escape_inner(apk_regex)
        );

        out.push('{');
        out.push_str("\"id\":\"");
        out.push_str(&json_escape_inner(&app.id));
        out.push_str("\",\"url\":\"");
        out.push_str(&json_escape_inner(&url));
        out.push_str("\",\"author\":\"");
        out.push_str(&json_escape_inner(&app.author));
        out.push_str("\",\"name\":\"");
        out.push_str(&json_escape_inner(&app.name));
        out.push_str("\",\"additionalSettings\":\"");
        out.push_str(&json_escape_inner(&inner_settings));
        out.push_str("\"}");
    }
    out.push_str("]}");
    out
}

/// RFC-8259 compliant JSON string content escaper (without outer quotes).
#[must_use]
pub fn json_escape_inner(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}
