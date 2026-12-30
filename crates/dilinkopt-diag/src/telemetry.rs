//! Zero-heap-allocation `[u8; 8192]` `/proc` telemetry sampler and pure-byte ASCII parsers.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{ProbeAvailability, TELEMETRY_BUF_BYTES};

/// Metric availability state for runtime `/proc` and `dumpsys` probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MetricAvailability {
    Available,
    Degraded,
    #[default]
    Restricted,
    UnexposedIsolatedEcu,
}

impl From<MetricAvailability> for ProbeAvailability {
    fn from(value: MetricAvailability) -> Self {
        match value {
            MetricAvailability::Available => Self::Available,
            MetricAvailability::Degraded => Self::Degraded,
            MetricAvailability::Restricted => Self::Restricted,
            MetricAvailability::UnexposedIsolatedEcu => Self::UnexposedIsolatedEcu,
        }
    }
}

impl From<ProbeAvailability> for MetricAvailability {
    fn from(value: ProbeAvailability) -> Self {
        match value {
            ProbeAvailability::Available => Self::Available,
            ProbeAvailability::Degraded => Self::Degraded,
            ProbeAvailability::Restricted => Self::Restricted,
            ProbeAvailability::UnexposedIsolatedEcu => Self::UnexposedIsolatedEcu,
        }
    }
}

/// Parsed `/proc/meminfo` snapshot in KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcMemInfo {
    pub total_kib: u64,
    pub available_kib: u64,
    pub cached_kib: u64,
    pub swap_total_kib: u64,
    pub swap_free_kib: u64,
    pub availability: MetricAvailability,
}

impl ProcMemInfo {
    /// Returns swap used in KiB (`swap_total_kib - swap_free_kib`, saturating).
    #[must_use]
    pub const fn swap_used_kib(&self) -> u64 {
        self.swap_total_kib.saturating_sub(self.swap_free_kib)
    }

    /// Returns RAM used in KiB (`total_kib - available_kib`, saturating).
    #[must_use]
    pub const fn used_kib(&self) -> u64 {
        self.total_kib.saturating_sub(self.available_kib)
    }
}

/// Raw CPU jiffies parsed from the aggregate `cpu ` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    /// Total idle ticks (`idle + iowait`).
    #[must_use]
    pub const fn idle_total(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// Total non-idle (busy) ticks.
    #[must_use]
    pub const fn busy_total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Grand total CPU ticks.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.busy_total().saturating_add(self.idle_total())
    }
}

/// Result of a two-sample `/proc/stat` CPU load reading.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CpuLoadSample {
    pub load_pct: Option<f32>,
    pub availability: MetricAvailability,
}

/// Zero-heap-allocation sampler holding a reusable `[u8; 8192]` buffer.
///
/// Once an `EACCES` (`PermissionDenied`) is observed on a procfs path, the sampler
/// latches the restriction state and stops polling that path to guarantee zero
/// wasted syscalls on Android 13/14 SELinux-restricted devices.
#[derive(Debug)]
pub struct TelemetrySampler {
    buf: [u8; TELEMETRY_BUF_BYTES],
    proc_meminfo_restricted: bool,
    proc_stat_restricted: bool,
    last_cpu: Option<CpuTimes>,
}

impl Default for TelemetrySampler {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetrySampler {
    /// Constructs a fresh sampler with a zeroed `[u8; 8192]` buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; TELEMETRY_BUF_BYTES],
            proc_meminfo_restricted: false,
            proc_stat_restricted: false,
            last_cpu: None,
        }
    }

    /// Returns whether `/proc/stat` has been latched as `Restricted` due to `EACCES`.
    #[must_use]
    pub const fn is_proc_stat_restricted(&self) -> bool {
        self.proc_stat_restricted
    }

    /// Returns whether `/proc/meminfo` has been latched as `Restricted` due to `EACCES`.
    #[must_use]
    pub const fn is_proc_meminfo_restricted(&self) -> bool {
        self.proc_meminfo_restricted
    }

    /// Resets latched restriction flags (e.g., after Shizuku/ADB elevation).
    pub fn reset_restrictions(&mut self) {
        self.proc_meminfo_restricted = false;
        self.proc_stat_restricted = false;
        self.last_cpu = None;
    }

    /// Samples `/proc/meminfo` using the reusable 8 KiB buffer.
    pub fn sample_meminfo(&mut self) -> ProcMemInfo {
        self.sample_meminfo_from_path(Path::new("/proc/meminfo"))
    }

    /// Samples a meminfo-formatted file at `path` into the reusable 8 KiB buffer.
    pub fn sample_meminfo_from_path(&mut self, path: &Path) -> ProcMemInfo {
        if self.proc_meminfo_restricted {
            return ProcMemInfo {
                availability: MetricAvailability::Restricted,
                ..ProcMemInfo::default()
            };
        }
        match self.read_into_buf(path) {
            Ok(n) => {
                let slice = self.buf.get(..n).unwrap_or(&[]);
                Self::parse_meminfo_bytes(slice)
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                self.proc_meminfo_restricted = true;
                ProcMemInfo {
                    availability: MetricAvailability::Restricted,
                    ..ProcMemInfo::default()
                }
            }
            Err(_) => ProcMemInfo {
                availability: MetricAvailability::Degraded,
                ..ProcMemInfo::default()
            },
        }
    }

    /// Samples `/proc/stat` and computes the two-sample CPU load delta.
    pub fn sample_cpu(&mut self) -> CpuLoadSample {
        self.sample_cpu_from_path(Path::new("/proc/stat"))
    }

    /// Samples a `/proc/stat`-formatted file at `path` into the reusable 8 KiB buffer.
    pub fn sample_cpu_from_path(&mut self, path: &Path) -> CpuLoadSample {
        if self.proc_stat_restricted {
            return CpuLoadSample {
                load_pct: None,
                availability: MetricAvailability::Restricted,
            };
        }
        match self.read_into_buf(path) {
            Ok(n) => {
                let slice = self.buf.get(..n).unwrap_or(&[]);
                let Some(curr) = Self::parse_proc_stat_cpu_bytes(slice) else {
                    return CpuLoadSample {
                        load_pct: None,
                        availability: MetricAvailability::Degraded,
                    };
                };
                let prev = self.last_cpu.replace(curr);
                match prev.and_then(|p| Self::compute_cpu_delta(p, curr)) {
                    Some(pct) => CpuLoadSample {
                        load_pct: Some(pct),
                        availability: MetricAvailability::Available,
                    },
                    None => CpuLoadSample {
                        load_pct: None,
                        availability: MetricAvailability::Degraded,
                    },
                }
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                self.proc_stat_restricted = true;
                CpuLoadSample {
                    load_pct: None,
                    availability: MetricAvailability::Restricted,
                }
            }
            Err(_) => CpuLoadSample {
                load_pct: None,
                availability: MetricAvailability::Degraded,
            },
        }
    }

    /// Feeds two raw `/proc/stat` byte slices through the zero-alloc parser to compute delta load.
    #[must_use]
    pub fn sample_cpu_from_bytes(&mut self, bytes: &[u8]) -> CpuLoadSample {
        let Some(curr) = Self::parse_proc_stat_cpu_bytes(bytes) else {
            return CpuLoadSample {
                load_pct: None,
                availability: MetricAvailability::Degraded,
            };
        };
        let prev = self.last_cpu.replace(curr);
        match prev.and_then(|p| Self::compute_cpu_delta(p, curr)) {
            Some(pct) => CpuLoadSample {
                load_pct: Some(pct),
                availability: MetricAvailability::Available,
            },
            None => CpuLoadSample {
                load_pct: None,
                availability: MetricAvailability::Degraded,
            },
        }
    }

    fn read_into_buf(&mut self, path: &Path) -> std::io::Result<usize> {
        let mut file = File::open(path)?;
        let mut total_read = 0usize;
        while let Some(dst) = self.buf.get_mut(total_read..) {
            if dst.is_empty() {
                break;
            }
            let n = file.read(dst)?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n);
        }
        Ok(total_read)
    }

    /// Hand-written zero-allocation ASCII byte parser for `/proc/meminfo`.
    #[must_use]
    pub fn parse_meminfo_bytes(bytes: &[u8]) -> ProcMemInfo {
        let mut info = ProcMemInfo::default();
        let mut found_total = false;
        let mut found_avail = false;
        let mut mem_free_fallback: Option<u64> = None;

        for line in bytes.split(|&b| b == b'\n') {
            if let Some(rest) = strip_prefix_bytes(line, b"MemTotal:") {
                if let Some(v) = parse_first_ascii_u64(rest) {
                    info.total_kib = v;
                    found_total = true;
                }
            } else if let Some(rest) = strip_prefix_bytes(line, b"MemAvailable:") {
                if let Some(v) = parse_first_ascii_u64(rest) {
                    info.available_kib = v;
                    found_avail = true;
                }
            } else if let Some(rest) = strip_prefix_bytes(line, b"MemFree:") {
                if let Some(v) = parse_first_ascii_u64(rest) {
                    mem_free_fallback = Some(v);
                }
            } else if let Some(rest) = strip_prefix_bytes(line, b"Cached:") {
                if let Some(v) = parse_first_ascii_u64(rest) {
                    info.cached_kib = v;
                }
            } else if let Some(rest) = strip_prefix_bytes(line, b"SwapTotal:") {
                if let Some(v) = parse_first_ascii_u64(rest) {
                    info.swap_total_kib = v;
                }
            } else if let Some(rest) = strip_prefix_bytes(line, b"SwapFree:")
                && let Some(v) = parse_first_ascii_u64(rest)
            {
                info.swap_free_kib = v;
            }
        }

        if !found_avail
            && let Some(free_kib) = mem_free_fallback
        {
            info.available_kib = free_kib.saturating_add(info.cached_kib);
            found_avail = true;
        }

        info.availability = if found_total && found_avail {
            MetricAvailability::Available
        } else if found_total {
            MetricAvailability::Degraded
        } else {
            MetricAvailability::Restricted
        };
        info
    }

    /// Hand-written zero-allocation ASCII byte parser for the aggregate `cpu ` line in `/proc/stat`.
    #[must_use]
    pub fn parse_proc_stat_cpu_bytes(bytes: &[u8]) -> Option<CpuTimes> {
        for line in bytes.split(|&b| b == b'\n') {
            let Some(rest) = strip_prefix_bytes(line, b"cpu ") else {
                continue;
            };
            let mut nums = [0u64; 8];
            let mut count = 0usize;
            let mut cur = rest;
            while count < nums.len() {
                let (val, tail) = parse_next_ascii_u64(cur)?;
                if let Some(slot) = nums.get_mut(count) {
                    *slot = val;
                }
                count = count.saturating_add(1);
                cur = tail;
                if count >= 4 && parse_next_ascii_u64(cur).is_none() {
                    break;
                }
            }
            if count < 4 {
                return None;
            }
            return Some(CpuTimes {
                user: nums.first().copied().unwrap_or(0),
                nice: nums.get(1).copied().unwrap_or(0),
                system: nums.get(2).copied().unwrap_or(0),
                idle: nums.get(3).copied().unwrap_or(0),
                iowait: nums.get(4).copied().unwrap_or(0),
                irq: nums.get(5).copied().unwrap_or(0),
                softirq: nums.get(6).copied().unwrap_or(0),
                steal: nums.get(7).copied().unwrap_or(0),
            });
        }
        None
    }

    /// Computes two-sample CPU utilization percentage (`0.0..=100.0`).
    #[must_use]
    pub fn compute_cpu_delta(prev: CpuTimes, curr: CpuTimes) -> Option<f32> {
        let total_delta = curr.total().checked_sub(prev.total())?;
        if total_delta == 0 {
            return None;
        }
        let busy_delta = curr.busy_total().saturating_sub(prev.busy_total());
        let pct = (busy_delta as f64 * 100.0) / (total_delta as f64);
        Some(pct.clamp(0.0, 100.0) as f32)
    }
}

fn strip_prefix_bytes<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if line.len() < prefix.len() {
        return None;
    }
    let head = line.get(..prefix.len())?;
    if head == prefix {
        line.get(prefix.len()..)
    } else {
        None
    }
}

fn parse_first_ascii_u64(bytes: &[u8]) -> Option<u64> {
    parse_next_ascii_u64(bytes).map(|(v, _)| v)
}

fn parse_next_ascii_u64(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b.is_ascii_digit() {
            break;
        }
        if b == b'\r' || b == b'\n' {
            return None;
        }
        idx = idx.saturating_add(1);
    }
    let mut acc: u64 = 0;
    let mut has_digit = false;
    while let Some(&b) = bytes.get(idx) {
        if !b.is_ascii_digit() {
            break;
        }
        has_digit = true;
        let digit = u64::from(b.saturating_sub(b'0'));
        acc = acc.saturating_mul(10).saturating_add(digit);
        idx = idx.saturating_add(1);
    }
    if !has_digit {
        return None;
    }
    let tail = bytes.get(idx..).unwrap_or(&[]);
    Some((acc, tail))
}
