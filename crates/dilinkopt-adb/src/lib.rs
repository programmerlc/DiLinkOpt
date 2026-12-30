//! Privilege & ADB transport abstraction (`PrivilegeTransport` trait),
//! type-state `PackageId` injection barrier, zero-shell-concatenation `ShellArgv`,
//! 3-class idempotency + 4-tier timeouts, dynamic `active_uid` resolution,
//! optional `libadb` adapter, 3-source staggered release resolver, and Obtainium JSON exporter.

pub mod package_id;
pub mod release_resolver;
pub mod transport;

use dilinkopt_log::LogModule;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

pub use package_id::PackageId;
pub use release_resolver::{
    AllSourcesFailedDiagnostic, ObtainiumAppEntry, ReleaseRepoSpec, ReleaseSourceKind,
    ReleaseSourceResolution, SourceAttemptDiagnostic, SourceProbeResponse, SourceProber,
    StaggerTimings, UpdateSourcePolicy, export_obtainium_json, json_escape_inner,
    resolve_release_source, resolve_release_source_with_timings, validate_mirror_prefix,
    validate_release_json_payload,
};
#[cfg(feature = "native-tls-adb")]
pub use transport::libadb_adapter::{LibAdbTransport, format_posix_quoted_argv};
pub use transport::{
    BoxFuture, MockTransport, PING_TIMEOUT, PrivilegeTransport, RecordedCommand, ShellArgv,
    TimeoutTier, classify_argv_idempotency, classify_argv_timeout, execute_with_policy,
    max_retries_for, resolve_active_user,
};

/// Logging module tag for ADB transport operations.
pub const LOG_MODULE: LogModule = LogModule::Adb;

/// Active privilege execution channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegeChannel {
    ZeroPerm,
    ShizukuUid2000,
    LibAdbUid2000,
    CliAdb,
}

/// Three-tier command idempotency & retry classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandIdempotency {
    ReadOnlyRetryable,
    WriteIdempotent,
    WriteOnceOnly,
}

/// Structured transport execution result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Errors produced by ADB / privileged transport execution.
#[derive(Debug, Error)]
pub enum AdbError {
    #[error("transport disconnected or helper down: {0}")]
    Disconnected(String),
    #[error("command timed out after {0} ms")]
    Timeout(u64),
    #[error("command cancelled")]
    Cancelled,
    #[error("command rejected by safety policy: {0}")]
    PolicyRejected(String),
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Checks cooperative cancellation before executing a transport step.
pub fn check_cancelled(token: &CancellationToken) -> Result<(), AdbError> {
    if token.is_cancelled() {
        Err(AdbError::Cancelled)
    } else {
        Ok(())
    }
}

/// Returns whether the native TLS wireless ADB (`libadb`) backend feature is compiled in.
#[must_use]
pub const fn native_tls_adb_enabled() -> bool {
    cfg!(feature = "native-tls-adb")
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::time::Instant;

    #[test]
    fn package_id_injection_barrier_blocks_attacks_and_allows_valid() {
        assert!(PackageId::new("android").is_ok());
        assert!(PackageId::new("io.dilinkopt.car").is_ok());
        assert!(PackageId::new("com.byd.appstartmanagement").is_ok());
        assert!(PackageId::new("com.autonavi.amapauto_v2").is_ok());

        for attack in [
            "",
            "singleword",
            "com.foo;rm -rf /",
            "com.foo|id",
            "com.foo&reboot",
            "com.foo$(id)",
            "com.foo`id`",
            "com.foo>out",
            "com.foo<in",
            "com.foo\nid",
            "com.foo\rid",
            "com.foo bar",
            "com..foo",
            ".com.foo",
            "com.123bad",
            "com.中文.pkg",
        ] {
            assert!(
                PackageId::new(attack).is_err(),
                "attack string `{attack}` must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn resolve_active_user_supports_user_0_and_android14_user_10() -> Result<(), AdbError> {
        let cancel = CancellationToken::new();

        let mock0 = MockTransport::new(PrivilegeChannel::ShizukuUid2000);
        mock0.push_ok("0\n");
        assert_eq!(resolve_active_user(&mock0, &cancel).await?, 0);

        let mock10 = MockTransport::new(PrivilegeChannel::LibAdbUid2000);
        mock10.push_ok("10\r\n");
        assert_eq!(resolve_active_user(&mock10, &cancel).await?, 10);

        let mock_bad = MockTransport::new(PrivilegeChannel::ShizukuUid2000);
        mock_bad.push_ok("not_a_number\n");
        assert!(resolve_active_user(&mock_bad, &cancel).await.is_err());

        // Ping 2s heartbeat check
        let mock_ping = MockTransport::new(PrivilegeChannel::ShizukuUid2000);
        mock_ping.push_ok("dilinkopt_pong\n");
        mock_ping.ping().await?;
        let recs = mock_ping.recorded_commands();
        assert_eq!(recs.first().map(|r| r.timeout), Some(Duration::from_secs(2)));

        Ok(())
    }

    #[tokio::test]
    async fn idempotency_tiers_and_four_tier_timeouts() -> Result<(), AdbError> {
        let cancel = CancellationToken::new();
        let pkg = PackageId::new("com.vendor.promo")?;

        // 1. ReadOnlyRetryable (5s, up to 2 retries = 3 attempts)
        let read_cmd = ShellArgv::dumpsys("thermalservice", &[])?;
        assert_eq!(read_cmd.classify_idempotency(), CommandIdempotency::ReadOnlyRetryable);
        assert_eq!(read_cmd.timeout_tier(), TimeoutTier::ReadOnly5s);

        let mock_ro = MockTransport::new(PrivilegeChannel::ShizukuUid2000);
        mock_ro.push_result(Err(AdbError::Timeout(5000)));
        mock_ro.push_result(Err(AdbError::Disconnected("transient".to_owned())));
        mock_ro.push_ok("Temperature{mValue=41.0}");
        let res = execute_with_policy(&mock_ro, &read_cmd, &cancel).await?;
        assert!(res.stdout.contains("41.0"));
        assert_eq!(mock_ro.recorded_commands().len(), 3);

        // 2. WriteIdempotent (pm disable-user -> 60s, max 1 retry = 2 attempts)
        let disable_cmd = ShellArgv::disable_user(10, &pkg);
        assert_eq!(disable_cmd.classify_idempotency(), CommandIdempotency::WriteIdempotent);
        assert_eq!(disable_cmd.timeout_tier(), TimeoutTier::PackageOp60s);

        let mock_wi = MockTransport::new(PrivilegeChannel::ShizukuUid2000);
        mock_wi.push_result(Err(AdbError::Timeout(60_000)));
        mock_wi.push_ok("Package disabled");
        let _ = execute_with_policy(&mock_wi, &disable_cmd, &cancel).await?;
        assert_eq!(mock_wi.recorded_commands().len(), 2);

        // 3. WriteOnceOnly (AOT compile -> 180s, ZERO retries!)
        let aot_cmd = ShellArgv::aot_compile(&pkg, "speed-profile")?;
        assert_eq!(aot_cmd.classify_idempotency(), CommandIdempotency::WriteOnceOnly);
        assert_eq!(aot_cmd.timeout_tier(), TimeoutTier::AotCompile180s);

        let mock_wo = MockTransport::new(PrivilegeChannel::ShizukuUid2000);
        mock_wo.push_result(Err(AdbError::Timeout(180_000)));
        mock_wo.push_ok("should never run");
        assert!(execute_with_policy(&mock_wo, &aot_cmd, &cancel).await.is_err());
        assert_eq!(mock_wo.recorded_commands().len(), 1);
        assert_eq!(
            mock_wo.recorded_commands().first().map(|r| r.timeout),
            Some(Duration::from_secs(180))
        );

        // Appops standard write -> 30s
        let appops_cmd = ShellArgv::appops_set(10, &pkg, "WAKE_LOCK", "ignore")?;
        assert_eq!(appops_cmd.timeout_tier(), TimeoutTier::WriteStandard30s);

        Ok(())
    }

    type ProbeBehavior = Box<
        dyn Fn(&str, CancellationToken) -> BoxFuture<'static, Result<SourceProbeResponse, String>>
            + Send
            + Sync,
    >;

    struct ScriptedProber {
        start_time: Instant,
        launch_times_ms: Mutex<Vec<(String, u64)>>,
        behavior: ProbeBehavior,
    }

    impl SourceProber for ScriptedProber {
        fn probe<'a>(
            &'a self,
            url: &'a str,
            _timeout: Duration,
            cancel: CancellationToken,
        ) -> BoxFuture<'a, Result<SourceProbeResponse, String>> {
            let elapsed = u64::try_from(self.start_time.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Ok(mut g) = self.launch_times_ms.lock() {
                g.push((url.to_owned(), elapsed));
            }
            (self.behavior)(url, cancel)
        }
    }

    #[tokio::test]
    async fn staggered_happy_eyeballs_github_win_cancels_lower_priority() {
        assert_eq!(
            StaggerTimings::default(),
            StaggerTimings {
                stagger_delay: Duration::from_millis(1200),
                primary_timeout: Duration::from_millis(2500),
                secondary_timeout: Duration::from_millis(3000),
            }
        );

        let fast_timings = StaggerTimings {
            stagger_delay: Duration::from_millis(120),
            primary_timeout: Duration::from_millis(250),
            secondary_timeout: Duration::from_millis(300),
        };

        let prober = Arc::new(ScriptedProber {
            start_time: Instant::now(),
            launch_times_ms: Mutex::new(Vec::new()),
            behavior: Box::new(|url, _cancel| {
                let u = url.to_owned();
                Box::pin(async move {
                    if u == "https://github.com/dilinkopt/app" {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(SourceProbeResponse {
                            status_code: 200,
                            content_type: Some("application/json".to_owned()),
                            body: "{\"tag_name\":\"v1.2.0\"}".to_owned(),
                        })
                    } else {
                        Err("should not have launched".to_owned())
                    }
                })
            }),
        });

        let spec = ReleaseRepoSpec {
            app_id: "io.dilinkopt.car".to_owned(),
            github_url: "https://github.com/dilinkopt/app".to_owned(),
            gitee_url: Some("https://gitee.com/dilinkopt/app".to_owned()),
            user_mirror_prefixes: vec!["https://mirror.example.org".to_owned()],
            policy: UpdateSourcePolicy::StaggeredGithubFirst,
        };

        let cancel = CancellationToken::new();
        let res =
            resolve_release_source_with_timings(&spec, Arc::clone(&prober), fast_timings, &cancel)
                .await;
        assert!(res.is_ok(), "expected github win");
        if let Ok(win) = res {
            assert_eq!(win.winning_kind, ReleaseSourceKind::GithubOfficial);
        }
        // Mirror (t=120ms) and Gitee (t=240ms) were cancelled before ever launching!
        let launches = prober
            .launch_times_ms
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        assert_eq!(launches.len(), 1);
    }

    #[tokio::test]
    async fn staggered_failover_rejects_fake_200_html_and_falls_back_to_gitee() {
        let fast_timings = StaggerTimings {
            stagger_delay: Duration::from_millis(80),
            primary_timeout: Duration::from_millis(200),
            secondary_timeout: Duration::from_millis(250),
        };

        let prober = Arc::new(ScriptedProber {
            start_time: Instant::now(),
            launch_times_ms: Mutex::new(Vec::new()),
            behavior: Box::new(|url, _cancel| {
                let u = url.to_owned();
                Box::pin(async move {
                    if u.starts_with("https://github.com/") {
                        // Hang past primary timeout
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err("never".to_owned())
                    } else if u.starts_with("https://proxy.example.org/") {
                        // Fake-200 proxy HTML hijack page!
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok(SourceProbeResponse {
                            status_code: 200,
                            content_type: Some("text/html; charset=utf-8".to_owned()),
                            body: "<!DOCTYPE html><html><body>Rate Limited</body></html>"
                                .to_owned(),
                        })
                    } else {
                        // Gitee official succeeds shortly after 2*stagger launch
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok(SourceProbeResponse {
                            status_code: 200,
                            content_type: Some("application/json".to_owned()),
                            body: "{\"tag_name\":\"v1.2.0\"}".to_owned(),
                        })
                    }
                })
            }),
        });

        let spec = ReleaseRepoSpec {
            app_id: "io.dilinkopt.car".to_owned(),
            github_url: "https://github.com/dilinkopt/app".to_owned(),
            gitee_url: Some("https://gitee.com/dilinkopt/app".to_owned()),
            user_mirror_prefixes: vec!["https://proxy.example.org/".to_owned()],
            policy: UpdateSourcePolicy::StaggeredGithubFirst,
        };

        let cancel = CancellationToken::new();
        let res =
            resolve_release_source_with_timings(&spec, Arc::clone(&prober), fast_timings, &cancel)
                .await;
        assert!(res.is_ok(), "expected gitee fallback win");
        if let Ok(win) = res {
            assert_eq!(win.winning_kind, ReleaseSourceKind::GiteeOfficial);

            // Verify monotonic staggered launch order (t0 < t1 < t2) with stagger separation
            let launches = prober
                .launch_times_ms
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            assert_eq!(launches.len(), 3);
            let t0 = launches.first().map(|x| x.1).unwrap_or(999);
            let t1 = launches.get(1).map(|x| x.1).unwrap_or(0);
            let t2 = launches.get(2).map(|x| x.1).unwrap_or(0);
            assert!(
                t1 >= t0.saturating_add(60),
                "expected staggered mirror launch: t0={t0}, t1={t1}"
            );
            assert!(
                t2 >= t1.saturating_add(60),
                "expected staggered gitee launch: t1={t1}, t2={t2}"
            );

            // Verify the fake-200 HTML attempt was explicitly recorded as failed
            assert!(win.attempts.iter().any(|a| {
                a.kind == ReleaseSourceKind::UserMirror && !a.ok && a.detail.contains("HTML")
            }));
        }
    }

    #[tokio::test]
    async fn all_three_sources_fail_returns_per_source_diagnostics_and_rejects_http_mirrors() {
        // Strict https:// mirror validation
        assert!(validate_mirror_prefix("http://insecure.proxy/").is_err());
        assert!(validate_mirror_prefix("https://user:pass@evil.org/").is_err());
        assert_eq!(
            validate_mirror_prefix("https://worker.mycar.dev").ok().as_deref(),
            Some("https://worker.mycar.dev/")
        );

        let fast_timings = StaggerTimings {
            stagger_delay: Duration::from_millis(40),
            primary_timeout: Duration::from_millis(90),
            secondary_timeout: Duration::from_millis(120),
        };

        let prober = Arc::new(ScriptedProber {
            start_time: Instant::now(),
            launch_times_ms: Mutex::new(Vec::new()),
            behavior: Box::new(|url, _cancel| {
                let u = url.to_owned();
                Box::pin(async move {
                    if u.starts_with("https://github.com/") {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err("timeout".to_owned())
                    } else if u.starts_with("https://worker.mycar.dev/") {
                        Ok(SourceProbeResponse {
                            status_code: 502,
                            content_type: None,
                            body: "Bad Gateway".to_owned(),
                        })
                    } else {
                        Ok(SourceProbeResponse {
                            status_code: 404,
                            content_type: None,
                            body: "Not Found".to_owned(),
                        })
                    }
                })
            }),
        });

        let spec = ReleaseRepoSpec {
            app_id: "io.dilinkopt.car".to_owned(),
            github_url: "https://github.com/dilinkopt/app".to_owned(),
            gitee_url: Some("https://gitee.com/dilinkopt/app".to_owned()),
            user_mirror_prefixes: vec!["https://worker.mycar.dev".to_owned()],
            policy: UpdateSourcePolicy::StaggeredGithubFirst,
        };

        let cancel = CancellationToken::new();
        let res = resolve_release_source_with_timings(&spec, prober, fast_timings, &cancel).await;
        assert!(
            matches!(&res, Err(Ok(_))),
            "expected AllSourcesFailedDiagnostic"
        );
        if let Err(Ok(diag)) = res {
            assert_eq!(diag.attempts.len(), 3);
            assert!(diag.attempts.iter().all(|a| !a.ok));
            assert!(diag.attempts.iter().any(|a| a.detail.contains("timeout")));
            assert!(diag.attempts.iter().any(|a| a.detail.contains("502")));
            assert!(diag.attempts.iter().any(|a| a.detail.contains("404")));
            assert_eq!(diag.recommended_actions.len(), 3);
        }
    }

    #[tokio::test]
    async fn mirror_first_5g_and_strict_sequential_policies() {
        let fast_timings = StaggerTimings {
            stagger_delay: Duration::from_millis(40),
            primary_timeout: Duration::from_millis(120),
            secondary_timeout: Duration::from_millis(150),
        };
        let cancel = CancellationToken::new();

        // MirrorFirst5G wins immediately on user mirror
        let mirror_prober = Arc::new(ScriptedProber {
            start_time: Instant::now(),
            launch_times_ms: Mutex::new(Vec::new()),
            behavior: Box::new(|url, _cancel| {
                let u = url.to_owned();
                Box::pin(async move {
                    if u.starts_with("https://cf.mycar.dev/") {
                        Ok(SourceProbeResponse {
                            status_code: 200,
                            content_type: Some("application/json".to_owned()),
                            body: "{\"tag_name\":\"v2.0.0\"}".to_owned(),
                        })
                    } else {
                        Err("unexpected".to_owned())
                    }
                })
            }),
        });
        let spec_5g = ReleaseRepoSpec {
            app_id: "io.dilinkopt.car".to_owned(),
            github_url: "https://github.com/dilinkopt/app".to_owned(),
            gitee_url: Some("https://gitee.com/dilinkopt/app".to_owned()),
            user_mirror_prefixes: vec!["https://cf.mycar.dev".to_owned()],
            policy: UpdateSourcePolicy::MirrorFirst5G,
        };
        let res_5g =
            resolve_release_source_with_timings(&spec_5g, mirror_prober, fast_timings, &cancel)
                .await;
        assert_eq!(
            res_5g.ok().map(|r| r.winning_kind),
            Some(ReleaseSourceKind::UserMirror)
        );

        // StrictSequential tries GitHub (503) -> UserMirror (200 JSON)
        let seq_prober = Arc::new(ScriptedProber {
            start_time: Instant::now(),
            launch_times_ms: Mutex::new(Vec::new()),
            behavior: Box::new(|url, _cancel| {
                let u = url.to_owned();
                Box::pin(async move {
                    if u.starts_with("https://github.com/") {
                        Ok(SourceProbeResponse {
                            status_code: 503,
                            content_type: None,
                            body: "unavailable".to_owned(),
                        })
                    } else {
                        Ok(SourceProbeResponse {
                            status_code: 200,
                            content_type: Some("application/json".to_owned()),
                            body: "{\"tag_name\":\"v2.0.0\"}".to_owned(),
                        })
                    }
                })
            }),
        });
        let spec_seq = ReleaseRepoSpec {
            policy: UpdateSourcePolicy::StrictSequential,
            ..spec_5g
        };
        let res_seq =
            resolve_release_source_with_timings(&spec_seq, seq_prober, fast_timings, &cancel).await;
        assert_eq!(
            res_seq.ok().map(|r| r.winning_kind),
            Some(ReleaseSourceKind::UserMirror)
        );
    }

    #[test]
    fn obtainium_json_exporter_rewrites_url_and_escapes_additional_settings() {
        let json = export_obtainium_json(&[
            ObtainiumAppEntry {
                id: "com.musicfree.app".to_owned(),
                name: "MusicFree".to_owned(),
                author: "maotoumao".to_owned(),
                github_url: "https://github.com/maotoumao/MusicFree".to_owned(),
                gitee_url: Some("https://gitee.com/maotoumao/MusicFree".to_owned()),
                winning_kind: ReleaseSourceKind::UserMirror,
                mirror_prefix_used: Some("https://my.worker.dev/".to_owned()),
                apk_filter_regex: None,
            },
            ObtainiumAppEntry {
                id: "io.dilinkopt.car".to_owned(),
                name: "DiLinkOpt \"宋享清风\"".to_owned(),
                author: "dilinkopt".to_owned(),
                github_url: "https://github.com/dilinkopt/dilinkopt".to_owned(),
                gitee_url: Some("https://gitee.com/dilinkopt/dilinkopt".to_owned()),
                winning_kind: ReleaseSourceKind::GiteeOfficial,
                mirror_prefix_used: None,
                apk_filter_regex: Some("arm64-v8a\\.apk$".to_owned()),
            },
        ]);

        assert!(json.starts_with("{\"apps\":["));
        assert!(json.ends_with("]}"));
        assert!(json.contains("\"url\":\"https://my.worker.dev/https://github.com/maotoumao/MusicFree\""));
        assert!(json.contains("\"url\":\"https://gitee.com/dilinkopt/dilinkopt\""));
        assert!(json.contains(r#"\"apkFilterRegEx\":\"arm64-v8a\""#));
        assert!(json.contains(r#"\"apkFilterRegEx\":\"arm64-v8a\\\\.apk$\""#));
        assert!(json.contains(r#"DiLinkOpt \"宋享清风\""#));
    }

    #[test]
    fn shell_argv_blocks_shell_concatenation_and_metacharacters() {
        assert!(ShellArgv::from_safe_args(&[]).is_err());
        assert!(ShellArgv::from_safe_args(&["getprop", "ro.build.display.id"]).is_ok());
        assert!(ShellArgv::from_safe_args(&["pm", "list;id"]).is_err());
        assert!(ShellArgv::from_safe_args(&["dumpsys", "alarm | cat"]).is_err());
        assert!(ShellArgv::from_safe_args(&["echo", "$(reboot)"]).is_err());
        assert!(ShellArgv::from_safe_args(&["echo", "a\nb"]).is_err());
    }
}
