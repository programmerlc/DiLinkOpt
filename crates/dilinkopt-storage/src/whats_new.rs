//! Self-upgrade What's New multi-version merge logic (§3.3).

use crate::models::{ChangelogCategory, ChangelogRelease, PendingWhatsNew};

/// Computes the pending What's New summary for an application cold start.
///
/// Rules (§3.3.3):
/// - Fresh install (`last_seen_build == 0`): returns `None` (proceed straight to 3-step wizard).
/// - Same version or downgrade (`current_build <= last_seen_build`): returns `None`.
/// - Multi-version upgrade (`current_build > last_seen_build`): gathers all releases in
///   `(last_seen_build, current_build]`, sorts them in **reverse chronological order**
///   (highest `version_code` first), and merges categorized highlights across every skipped version.
#[must_use]
pub fn compute_pending_whats_new(
    current_build: u32,
    last_seen_build: u32,
    changelog_entries: &[ChangelogRelease],
) -> Option<PendingWhatsNew> {
    if last_seen_build == 0 || current_build <= last_seen_build {
        return None;
    }

    let mut releases: Vec<ChangelogRelease> = changelog_entries
        .iter()
        .filter(|r| r.version_code > last_seen_build && r.version_code <= current_build)
        .cloned()
        .collect();

    if releases.is_empty() {
        return None;
    }

    // Reverse chronological order: newest release first.
    releases.sort_by_key(|a| std::cmp::Reverse(a.version_code));

    let mut merged_features = Vec::new();
    let mut merged_optimizations = Vec::new();
    let mut merged_security_fixes = Vec::new();

    for rel in &releases {
        for item in &rel.items {
            match item.category {
                ChangelogCategory::Feature => merged_features.push(item.clone()),
                ChangelogCategory::Optimization => merged_optimizations.push(item.clone()),
                ChangelogCategory::SecurityFix => merged_security_fixes.push(item.clone()),
            }
        }
    }

    Some(PendingWhatsNew {
        from_version_code: last_seen_build,
        to_version_code: current_build,
        releases,
        merged_features,
        merged_optimizations,
        merged_security_fixes,
    })
}
