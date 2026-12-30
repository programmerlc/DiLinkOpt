//! Permanent `FileSieve` Exemption Firewall protecting BYD vehicle, dashcam,
//! navigation, WebView IndexedDB, camera, and DiLinkOpt rollback data from deletion.

use std::path::Path;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::{CleanerError, PROTECTED_PATH_SEGMENTS};

/// Exact path segments that are permanently protected (case-insensitive).
const PERMANENT_EXACT_SEGMENTS: &[&str] = &[
    "emergency",
    "lock",
    "event",
    "sentry",
    "byd",
    "autonavi",
    "amap",
    ".indexeddb.leveldb",
    "dilinkopt",
];

/// Segment substring/prefix markers that permanently protect vehicle/navigation/DiLinkOpt namespaces.
const PERMANENT_CONTAINS_MARKERS: &[&str] = &[
    ".indexeddb.leveldb",
    "autonavi",
    "dilinkopt",
    "com.byd.",
    "com.dilink.",
    "com.amap.",
];

/// Segment prefixes that permanently protect dashcam/sentry/BYD folders.
const PERMANENT_PREFIX_MARKERS: &[&str] = &["emergency", "sentry", "byd_", "byd-"];

/// Configuration for `FileSieve`.
///
/// Note: The 9 core vehicle/dashcam/navigation/DiLinkOpt protections are HARD-CODED
/// and CANNOT be disabled by configuration. Only `DCIM/Camera` may be explicitly
/// opted out via `allow_dcim_camera = true`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSieveConfig {
    /// Set `true` ONLY when the user explicitly opts in to scanning/cleaning `DCIM/Camera`.
    pub allow_dcim_camera: bool,
    /// Additional user-configured case-insensitive path prefixes to protect.
    #[serde(default)]
    pub extra_exempt_prefixes: Vec<String>,
    /// Additional user-configured regex patterns (matched against normalized `/`-separated paths).
    #[serde(default)]
    pub extra_exempt_regexes: Vec<String>,
}

/// Explanation of why `FileSieve` blocked an item from modification or deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExemptionMatch {
    pub rule: String,
    pub path: String,
}

/// Permanent vehicle-safety exemption firewall.
#[derive(Debug, Clone)]
pub struct FileSieve {
    allow_dcim_camera: bool,
    extra_prefixes_lower: Vec<String>,
    extra_regexes: Vec<Regex>,
}

impl Default for FileSieve {
    fn default() -> Self {
        Self::new()
    }
}

impl FileSieve {
    /// Creates a default `FileSieve` with all permanent protections + `DCIM/Camera` enabled.
    #[must_use]
    pub fn new() -> Self {
        Self {
            allow_dcim_camera: false,
            extra_prefixes_lower: Vec::new(),
            extra_regexes: Vec::new(),
        }
    }

    /// Creates a `FileSieve` with custom configuration (preserving all permanent protections).
    pub fn with_config(config: &FileSieveConfig) -> Result<Self, CleanerError> {
        let extra_prefixes_lower = config
            .extra_exempt_prefixes
            .iter()
            .filter(|p| !p.trim().is_empty())
            .map(|p| normalize_slashes(p).to_ascii_lowercase())
            .collect();

        let mut extra_regexes = Vec::with_capacity(config.extra_exempt_regexes.len());
        for pattern in &config.extra_exempt_regexes {
            let re = Regex::new(pattern).map_err(|err| {
                CleanerError::InvalidConfig(format!("invalid FileSieve regex '{pattern}': {err}"))
            })?;
            extra_regexes.push(re);
        }

        Ok(Self {
            allow_dcim_camera: config.allow_dcim_camera,
            extra_prefixes_lower,
            extra_regexes,
        })
    }

    /// Returns the list of permanent vehicle-protection segment names.
    #[must_use]
    pub const fn permanent_segments() -> &'static [&'static str] {
        PROTECTED_PATH_SEGMENTS
    }

    /// Returns `Some(ExemptionMatch)` if `path` is protected and MUST NOT be deleted.
    #[must_use]
    pub fn check_protected(&self, path: &Path) -> Option<ExemptionMatch> {
        let normalized = normalize_path(path);
        let normalized_lower = normalized.to_ascii_lowercase();

        let mut segments_lower: Vec<String> = Vec::new();
        for raw_seg in normalized.split('/').filter(|s| !s.is_empty()) {
            let seg = raw_seg.to_ascii_lowercase();
            if PERMANENT_EXACT_SEGMENTS.contains(&seg.as_str()) {
                return Some(ExemptionMatch {
                    rule: format!("permanent_segment:{seg}"),
                    path: normalized,
                });
            }
            for &marker in PERMANENT_CONTAINS_MARKERS {
                if seg.contains(marker) {
                    return Some(ExemptionMatch {
                        rule: format!("permanent_marker:{marker}"),
                        path: normalized,
                    });
                }
            }
            for &prefix in PERMANENT_PREFIX_MARKERS {
                if seg.starts_with(prefix) {
                    return Some(ExemptionMatch {
                        rule: format!("permanent_prefix:{prefix}"),
                        path: normalized,
                    });
                }
            }
            segments_lower.push(seg);
        }

        // Protect `DCIM/Camera` unless explicitly opted out.
        if !self.allow_dcim_camera {
            for pair in segments_lower.windows(2) {
                if pair.first().map(String::as_str) == Some("dcim")
                    && pair.get(1).map(String::as_str) == Some("camera")
                {
                    return Some(ExemptionMatch {
                        rule: "permanent_path:DCIM/Camera".to_owned(),
                        path: normalized,
                    });
                }
            }
        }

        // Check user-supplied prefix exemptions.
        for prefix in &self.extra_prefixes_lower {
            if normalized_lower.starts_with(prefix.as_str()) {
                return Some(ExemptionMatch {
                    rule: format!("extra_prefix:{prefix}"),
                    path: normalized,
                });
            }
        }

        // Check user-supplied regex exemptions.
        for re in &self.extra_regexes {
            if re.is_match(&normalized) {
                return Some(ExemptionMatch {
                    rule: format!("extra_regex:{}", re.as_str()),
                    path: normalized,
                });
            }
        }

        None
    }

    /// Convenience boolean wrapper around `check_protected`.
    #[must_use]
    pub fn is_protected(&self, path: &Path) -> bool {
        self.check_protected(path).is_some()
    }

    /// Guard returning `Err(CleanerError::ProtectedPath)` if `path` is protected.
    pub fn ensure_deletable(&self, path: &Path) -> Result<(), CleanerError> {
        if let Some(m) = self.check_protected(path) {
            Err(CleanerError::ProtectedPath(format!(
                "{} (matched {})",
                m.path, m.rule
            )))
        } else {
            Ok(())
        }
    }
}

fn normalize_slashes(raw: &str) -> String {
    raw.replace('\\', "/")
}

pub(crate) fn normalize_path(path: &Path) -> String {
    normalize_slashes(&path.to_string_lossy())
}
