//! 4-Level `DeviceProfile` specificity rules engine, embedded BYD DiLink 100 &
//! Apache-2.0 LibChecker-Rules `.so` catalog, 8 MiB external UAD loader,
//! 3-Lock BYD-Redline Guard, and `.dilinkopt.json` club recipe sanitizer.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::{AuditError, RiskTier, sha256_hex};

/// Embedded built-in BYD DiLink 100 / MT8673 rules JSON.
pub const BUILTIN_BYD_RULES_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rules/byd_dilink100_rules.json"
));

/// Embedded Apache-2.0 LibChecker-Rules `.so` subset JSON.
pub const BUILTIN_SDK_SO_RULES_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rules/sdk_so_subset_apache2.json"
));

/// Maximum accepted size for external UAD JSON imports (8 MiB hard cap).
pub const MAX_EXTERNAL_UAD_BYTES: usize = 8 * 1024 * 1024;

/// Explicit Chinese reason for unmatched packages enforcing `Unknown != Safe`.
pub const UNKNOWN_NOT_SAFE_REASON_ZH: &str = "未收录包，未知不等于安全";

/// Target device identity used for 4-level specificity resolution:
/// `MODEL` (3) > `ROM:ver` (2) > `BRAND`/`SOC` (1) > `External UAD` (0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub model: String,
    pub rom_version: String,
    pub brand: String,
    pub soc: String,
}

impl DeviceProfile {
    /// Default profile for the 2026 BYD Song Ultra EV (DiLink 100 / MT8673).
    #[must_use]
    pub fn song_ultra_ev_default() -> Self {
        Self {
            model: "song_ultra_ev".to_owned(),
            rom_version: "dilink100:2606".to_owned(),
            brand: "byd".to_owned(),
            soc: "mt8673".to_owned(),
        }
    }
}

/// Static/runtime signals evaluated by the 3-Lock BYD-Redline Guard.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedlineLockSignals {
    pub shared_user_id: Option<String>,
    pub persistent: bool,
    pub matches_platform_signature: bool,
}

/// Individual lock reasons that hard-lock a package to `RiskTier::BydRedline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedlineLockReason {
    BuiltinRedlineRule(String),
    RedlinePrefix(String),
    SystemSharedUserId,
    PersistentApplication,
    PlatformSignatureMatch,
}

/// Source tier that won rule resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RuleSpecificity {
    ExternalUad = 0,
    BrandOrSoc = 1,
    RomVersion = 2,
    Model = 3,
}

/// Classification outcome for a single package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageClassification {
    pub package_name: String,
    pub tier: RiskTier,
    pub hard_locked: bool,
    pub specificity: Option<RuleSpecificity>,
    pub matched_scope: Option<String>,
    pub display_name_zh: Option<String>,
    pub category: Option<String>,
    pub reason_zh: String,
    pub impact_warning_zh: Option<String>,
    pub recommended_action: String,
    pub redline_locks: Vec<RedlineLockReason>,
    pub overridden_external_uad: bool,
}

/// OSS replacement suggestion embedded in built-in rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OssReplacement {
    pub name: String,
    pub package_hint: String,
    pub repo_url: String,
    pub note_zh: String,
}

#[derive(Debug, Clone, Deserialize)]
struct BuiltinRulesFile {
    schema_version: u32,
    ruleset_id: String,
    ruleset_version: String,
    redline_prefixes: Vec<RedlinePrefixRule>,
    rules: Vec<BuiltinPackageRule>,
}

/// Prefix rule hard-locking BYD/DiLink/MTK/SOME-IP/Car namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedlinePrefixRule {
    pub prefix: String,
    pub tier: RiskTier,
    pub scope: String,
    pub priority: u32,
    pub reason_zh: String,
}

/// Single exact-package rule entry from `byd_dilink100_rules.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinPackageRule {
    pub package_name: String,
    pub tier: RiskTier,
    pub scope: String,
    pub priority: u32,
    pub display_name_zh: String,
    pub category: String,
    pub plain_description_zh: String,
    pub impact_warning_zh: String,
    pub recommended_action: String,
    #[serde(default)]
    pub oss_replacements: Vec<OssReplacement>,
}

#[derive(Debug, Clone)]
struct ExternalUadRule {
    tier: RiskTier,
    list: String,
    description: String,
    removal: String,
}

/// Native `.so` SDK rule entry derived from Apache-2.0 LibChecker-Rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkSoRule {
    pub pattern: String,
    pub match_type: String,
    pub name: String,
    pub name_zh: String,
    pub category: String,
    pub risk_tag: String,
    pub description_zh: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SdkSoRulesFile {
    schema_version: u32,
    license: String,
    rules: Vec<SdkSoRule>,
}

/// Indexed `.so` library matcher loaded once in memory.
#[derive(Debug, Clone)]
pub struct SdkSoCatalog {
    pub schema_version: u32,
    pub license: String,
    exact: HashMap<String, SdkSoRule>,
    prefixes: Vec<SdkSoRule>,
}

impl SdkSoCatalog {
    /// Returns the lazily initialized built-in Apache-2.0 SDK `.so` catalog.
    pub fn builtin() -> Result<&'static Self, AuditError> {
        static CATALOG: OnceLock<Result<SdkSoCatalog, String>> = OnceLock::new();
        let res = CATALOG.get_or_init(|| {
            Self::from_json_str(BUILTIN_SDK_SO_RULES_JSON).map_err(|e| e.to_string())
        });
        match res {
            Ok(cat) => Ok(cat),
            Err(msg) => Err(AuditError::Ruleset(msg.clone())),
        }
    }

    /// Parses an SDK `.so` catalog JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, AuditError> {
        let parsed: SdkSoRulesFile = serde_json::from_str(json)
            .map_err(|e| AuditError::Ruleset(format!("invalid sdk_so rules JSON: {e}")))?;
        let mut exact = HashMap::new();
        let mut prefixes = Vec::new();
        for rule in parsed.rules {
            if rule.match_type == "prefix" {
                prefixes.push(rule);
            } else {
                exact.insert(rule.pattern.clone(), rule);
            }
        }
        Ok(Self {
            schema_version: parsed.schema_version,
            license: parsed.license,
            exact,
            prefixes,
        })
    }

    /// Matches a `.so` file name (e.g. `libflutter.so` or `lib/arm64-v8a/libflutter.so`).
    #[must_use]
    pub fn match_so_name(&self, raw_name: &str) -> Option<&SdkSoRule> {
        let base = raw_name.rsplit('/').next().unwrap_or(raw_name);
        if let Some(rule) = self.exact.get(base) {
            return Some(rule);
        }
        self.prefixes
            .iter()
            .find(|rule| base.starts_with(rule.pattern.as_str()))
    }

    /// Total number of loaded `.so` rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.exact.len().saturating_add(self.prefixes.len())
    }
}

#[derive(Debug, Clone)]
struct BuiltinStore {
    schema_version: u32,
    ruleset_id: String,
    ruleset_version: String,
    redline_prefixes: Vec<RedlinePrefixRule>,
    rules_by_pkg: HashMap<String, Vec<BuiltinPackageRule>>,
}

fn builtin_store() -> Result<&'static BuiltinStore, AuditError> {
    static STORE: OnceLock<Result<BuiltinStore, String>> = OnceLock::new();
    let res = STORE.get_or_init(|| {
        let parsed: BuiltinRulesFile = serde_json::from_str(BUILTIN_BYD_RULES_JSON)
            .map_err(|e| format!("failed to parse embedded BYD rules JSON: {e}"))?;
        let mut rules_by_pkg: HashMap<String, Vec<BuiltinPackageRule>> = HashMap::new();
        for rule in parsed.rules {
            rules_by_pkg
                .entry(rule.package_name.clone())
                .or_default()
                .push(rule);
        }
        Ok(BuiltinStore {
            schema_version: parsed.schema_version,
            ruleset_id: parsed.ruleset_id,
            ruleset_version: parsed.ruleset_version,
            redline_prefixes: parsed.redline_prefixes,
            rules_by_pkg,
        })
    });
    match res {
        Ok(s) => Ok(s),
        Err(msg) => Err(AuditError::Ruleset(msg.clone())),
    }
}

fn pkg_name_regex() -> Result<&'static Regex, AuditError> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    let res = RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$").map_err(|e| e.to_string())
    });
    match res {
        Ok(re) => Ok(re),
        Err(msg) => Err(AuditError::Ruleset(msg.clone())),
    }
}

/// 4-Level `DeviceProfile` specificity rules engine with optional validated external UAD layer.
#[derive(Debug, Clone)]
pub struct RuleEngine {
    extra_rules: HashMap<String, Vec<BuiltinPackageRule>>,
    external_uad: HashMap<String, ExternalUadRule>,
}

impl RuleEngine {
    /// Creates a new `RuleEngine` backed by the embedded BYD DiLink 100 ruleset and SDK catalog.
    pub fn new() -> Result<Self, AuditError> {
        let _ = builtin_store()?;
        let _ = SdkSoCatalog::builtin()?;
        Ok(Self {
            extra_rules: HashMap::new(),
            external_uad: HashMap::new(),
        })
    }

    /// Returns metadata `(schema_version, ruleset_id, ruleset_version)` of embedded rules.
    pub fn builtin_metadata(&self) -> Result<(u32, &'static str, &'static str), AuditError> {
        let store = builtin_store()?;
        Ok((
            store.schema_version,
            store.ruleset_id.as_str(),
            store.ruleset_version.as_str(),
        ))
    }

    /// Adds a custom profile-scoped rule (e.g. `MODEL:song_ultra_ev` or `ROM:dilink100:2609`).
    pub fn add_rule(&mut self, rule: BuiltinPackageRule) -> Result<(), AuditError> {
        let re = pkg_name_regex()?;
        if !re.is_match(&rule.package_name) {
            return Err(AuditError::Ruleset(format!(
                "invalid package name in rule: {}",
                rule.package_name
            )));
        }
        self.extra_rules
            .entry(rule.package_name.clone())
            .or_default()
            .push(rule);
        Ok(())
    }

    /// Loads an optional external Universal Android Debloater (UAD) JSON payload.
    ///
    /// Enforces a hard **8 MiB** cap and strict schema validation before committing.
    /// Note: BYD-Redline and MTK redline prefixes/rules ALWAYS override loaded UAD entries.
    pub fn load_external_uad_json(&mut self, bytes: &[u8]) -> Result<usize, AuditError> {
        if bytes.len() > MAX_EXTERNAL_UAD_BYTES {
            return Err(AuditError::Ruleset(format!(
                "external UAD JSON size {} exceeds hard 8 MiB limit",
                bytes.len()
            )));
        }
        let val: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| AuditError::Ruleset(format!("invalid external UAD JSON: {e}")))?;

        let pkg_re = pkg_name_regex()?;
        let mut staged: HashMap<String, ExternalUadRule> = HashMap::new();

        match val {
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    return Err(AuditError::Ruleset(
                        "external UAD JSON object cannot be empty".to_owned(),
                    ));
                }
                for (pkg, entry) in map {
                    if !pkg_re.is_match(&pkg) {
                        return Err(AuditError::Ruleset(format!(
                            "invalid UAD package id '{pkg}'"
                        )));
                    }
                    let parsed = validate_uad_entry(&entry, &pkg)?;
                    staged.insert(pkg, parsed);
                }
            }
            serde_json::Value::Array(items) => {
                if items.is_empty() {
                    return Err(AuditError::Ruleset(
                        "external UAD JSON array cannot be empty".to_owned(),
                    ));
                }
                for entry in items {
                    let Some(pkg) = entry.get("id").and_then(serde_json::Value::as_str) else {
                        return Err(AuditError::Ruleset(
                            "UAD array entry missing string field 'id'".to_owned(),
                        ));
                    };
                    if !pkg_re.is_match(pkg) {
                        return Err(AuditError::Ruleset(format!(
                            "invalid UAD package id '{pkg}'"
                        )));
                    }
                    let parsed = validate_uad_entry(&entry, pkg)?;
                    staged.insert(pkg.to_owned(), parsed);
                }
            }
            _ => {
                return Err(AuditError::Ruleset(
                    "external UAD JSON must be a top-level object or array".to_owned(),
                ));
            }
        }

        let count = staged.len();
        self.external_uad = staged;
        Ok(count)
    }

    /// Evaluates a package (case-sensitive!) against the 4-level specificity hierarchy
    /// and the 3-Lock BYD-Redline Guard.
    pub fn classify_package(
        &self,
        package_name: &str,
        profile: &DeviceProfile,
        signals: &RedlineLockSignals,
    ) -> Result<PackageClassification, AuditError> {
        let store = builtin_store()?;

        // 1. Collect 3-Lock BYD-Redline Guard signals + prefix/exact redline checks.
        let mut redline_locks = Vec::new();
        let mut matched_prefix_rule: Option<&RedlinePrefixRule> = None;

        for prefix_rule in &store.redline_prefixes {
            if package_name.starts_with(prefix_rule.prefix.as_str())
                && scope_specificity(&prefix_rule.scope, profile).is_some()
            {
                redline_locks.push(RedlineLockReason::RedlinePrefix(prefix_rule.prefix.clone()));
                if matched_prefix_rule
                    .is_none_or(|cur| prefix_rule.priority > cur.priority)
                {
                    matched_prefix_rule = Some(prefix_rule);
                }
            }
        }

        if signals.shared_user_id.as_deref() == Some("android.uid.system") {
            redline_locks.push(RedlineLockReason::SystemSharedUserId);
        }
        if signals.persistent {
            redline_locks.push(RedlineLockReason::PersistentApplication);
        }
        if signals.matches_platform_signature {
            redline_locks.push(RedlineLockReason::PlatformSignatureMatch);
        }

        // 2. Find best matching built-in / custom exact rule (strictly case-sensitive!).
        let mut best_rule: Option<(&BuiltinPackageRule, RuleSpecificity, u8)> = None;
        let builtin_candidates = store.rules_by_pkg.get(package_name).into_iter().flatten();
        let extra_candidates = self.extra_rules.get(package_name).into_iter().flatten();

        for rule in builtin_candidates.chain(extra_candidates) {
            if let Some((spec, sub_rank)) = scope_specificity(&rule.scope, profile) {
                let is_better = match best_rule {
                    None => true,
                    Some((cur_rule, cur_spec, cur_sub)) => {
                        (spec, sub_rank, rule.priority, tier_strictness(rule.tier))
                            > (
                                cur_spec,
                                cur_sub,
                                cur_rule.priority,
                                tier_strictness(cur_rule.tier),
                            )
                    }
                };
                if is_better {
                    best_rule = Some((rule, spec, sub_rank));
                }
            }
        }

        if let Some((rule, _, _)) = best_rule
            && rule.tier == RiskTier::BydRedline
        {
            redline_locks.push(RedlineLockReason::BuiltinRedlineRule(
                rule.package_name.clone(),
            ));
        }

        let external_uad_hit = self.external_uad.get(package_name);

        // 3. Enforce BYD-Redline 3-Lock unconditionally (ALWAYS overrides external UAD!).
        if !redline_locks.is_empty() {
            let (spec, scope, display_name_zh, category, reason_zh, impact_warning_zh) =
                if let Some((rule, spec, _)) = best_rule {
                    (
                        Some(spec),
                        Some(rule.scope.clone()),
                        Some(rule.display_name_zh.clone()),
                        Some(rule.category.clone()),
                        rule.plain_description_zh.clone(),
                        Some(rule.impact_warning_zh.clone()),
                    )
                } else if let Some(prefix_rule) = matched_prefix_rule {
                    let spec = scope_specificity(&prefix_rule.scope, profile).map(|(s, _)| s);
                    (
                        spec,
                        Some(prefix_rule.scope.clone()),
                        None,
                        Some("byd_redline_prefix".to_owned()),
                        prefix_rule.reason_zh.clone(),
                        Some("命中 BYD-Redline 保护红线，默认物理锁定防误操作。".to_owned()),
                    )
                } else {
                    (
                        Some(RuleSpecificity::BrandOrSoc),
                        Some("STATIC_3LOCK_GUARD".to_owned()),
                        None,
                        Some("system_redline_guard".to_owned()),
                        "命中静态三保险（system sharedUserId / persistent / 平台签名），强制按红线上锁。".to_owned(),
                        Some("系统级或整车同签名核心包，严禁自动停用。".to_owned()),
                    )
                };

            return Ok(PackageClassification {
                package_name: package_name.to_owned(),
                tier: RiskTier::BydRedline,
                hard_locked: true,
                specificity: spec,
                matched_scope: scope,
                display_name_zh,
                category,
                reason_zh,
                impact_warning_zh,
                recommended_action: "Lock".to_owned(),
                redline_locks,
                overridden_external_uad: external_uad_hit.is_some(),
            });
        }

        // 4. Built-in / profile-scoped exact rule (specificity 1..=3 beats UAD specificity 0).
        if let Some((rule, spec, _)) = best_rule {
            return Ok(PackageClassification {
                package_name: package_name.to_owned(),
                tier: rule.tier,
                hard_locked: rule.tier == RiskTier::BydRedline,
                specificity: Some(spec),
                matched_scope: Some(rule.scope.clone()),
                display_name_zh: Some(rule.display_name_zh.clone()),
                category: Some(rule.category.clone()),
                reason_zh: rule.plain_description_zh.clone(),
                impact_warning_zh: Some(rule.impact_warning_zh.clone()),
                recommended_action: rule.recommended_action.clone(),
                redline_locks,
                overridden_external_uad: external_uad_hit.is_some(),
            });
        }

        // 5. External UAD rule (specificity 0).
        if let Some(uad) = external_uad_hit {
            let recommended_action = match uad.tier {
                RiskTier::Safe => "DisableTierA",
                RiskTier::Caution => "RestrictBackground",
                RiskTier::SystemCore | RiskTier::BydRedline => "Lock",
            };
            return Ok(PackageClassification {
                package_name: package_name.to_owned(),
                tier: uad.tier,
                hard_locked: false,
                specificity: Some(RuleSpecificity::ExternalUad),
                matched_scope: Some(format!("EXTERNAL_UAD:{}:{}", uad.list, uad.removal)),
                display_name_zh: None,
                category: Some(uad.list.clone()),
                reason_zh: uad.description.clone(),
                impact_warning_zh: Some(format!("外部导入 UAD 规则（removal={}），请复核实车影响。", uad.removal)),
                recommended_action: recommended_action.to_owned(),
                redline_locks,
                overridden_external_uad: false,
            });
        }

        // 6. Strict Unknown != Safe fallback.
        Ok(PackageClassification {
            package_name: package_name.to_owned(),
            tier: RiskTier::Caution,
            hard_locked: false,
            specificity: None,
            matched_scope: None,
            display_name_zh: None,
            category: None,
            reason_zh: UNKNOWN_NOT_SAFE_REASON_ZH.to_owned(),
            impact_warning_zh: Some("未收录软件包默认归为谨慎级别，避免误伤车载依赖。".to_owned()),
            recommended_action: "Keep".to_owned(),
            redline_locks,
            overridden_external_uad: false,
        })
    }
}

fn tier_strictness(tier: RiskTier) -> u8 {
    match tier {
        RiskTier::BydRedline => 4,
        RiskTier::SystemCore => 3,
        RiskTier::Caution => 2,
        RiskTier::Safe => 1,
    }
}

fn scope_specificity(scope: &str, profile: &DeviceProfile) -> Option<(RuleSpecificity, u8)> {
    if let Some(model) = scope.strip_prefix("MODEL:") {
        return (model == profile.model).then_some((RuleSpecificity::Model, 2));
    }
    if let Some(rom) = scope.strip_prefix("ROM:") {
        if rom == profile.rom_version {
            return Some((RuleSpecificity::RomVersion, 2));
        }
        let profile_rom_base = profile
            .rom_version
            .split(':')
            .next()
            .unwrap_or(&profile.rom_version);
        if rom == profile_rom_base {
            return Some((RuleSpecificity::RomVersion, 1));
        }
        return None;
    }
    if let Some(brand) = scope.strip_prefix("BRAND:") {
        return (brand == profile.brand).then_some((RuleSpecificity::BrandOrSoc, 2));
    }
    if let Some(soc) = scope.strip_prefix("SOC:") {
        return (soc == profile.soc).then_some((RuleSpecificity::BrandOrSoc, 2));
    }
    if matches!(scope, "AOSP" | "COMMERCIAL" | "GENERIC") {
        return Some((RuleSpecificity::BrandOrSoc, 1));
    }
    None
}

fn validate_uad_entry(entry: &serde_json::Value, pkg: &str) -> Result<ExternalUadRule, AuditError> {
    let Some(obj) = entry.as_object() else {
        return Err(AuditError::Ruleset(format!(
            "UAD entry for '{pkg}' must be a JSON object"
        )));
    };
    let Some(removal) = obj.get("removal").and_then(serde_json::Value::as_str) else {
        return Err(AuditError::Ruleset(format!(
            "UAD entry for '{pkg}' missing string field 'removal'"
        )));
    };
    let tier = match removal {
        "Recommended" => RiskTier::Safe,
        "Advanced" | "Expert" => RiskTier::Caution,
        "Unsafe" => RiskTier::SystemCore,
        other => {
            return Err(AuditError::Ruleset(format!(
                "UAD entry for '{pkg}' has invalid removal value '{other}'"
            )));
        }
    };
    let list = obj
        .get("list")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AuditError::Ruleset(format!("UAD entry for '{pkg}' missing string field 'list'"))
        })?;
    let description = obj
        .get("description")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AuditError::Ruleset(format!(
                "UAD entry for '{pkg}' missing string field 'description'"
            ))
        })?;
    if description.len() > 8192 {
        return Err(AuditError::Ruleset(format!(
            "UAD description for '{pkg}' exceeds 8 KiB limit"
        )));
    }
    Ok(ExternalUadRule {
        tier,
        list: list.to_owned(),
        description: description.to_owned(),
        removal: removal.to_owned(),
    })
}

/// Declarative club-shared recipe action (strictly zero raw shell strings!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClubRecipeAction {
    pub package_name: String,
    pub action: ClubActionKind,
}

/// Allowed declarative action kinds in `.dilinkopt.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClubActionKind {
    DisableTierA,
    RestrictBackground,
}

/// Declarative `.dilinkopt.json` recipe shared in car-owner clubs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClubRecipe {
    pub schema_version: u32,
    pub target_model: String,
    pub target_soc: String,
    pub target_rom: String,
    pub actions: Vec<ClubRecipeAction>,
    pub canonical_sha256: String,
}

/// Result of sanitizing a `.dilinkopt.json` recipe through the local BYD-Redline firewall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedClubRecipe {
    pub accepted_actions: Vec<ClubRecipeAction>,
    pub stripped_redline_packages: Vec<String>,
    pub cross_device_warnings: Vec<String>,
}

/// Computes canonical SHA-256 over the declarative fields of a `ClubRecipe`.
pub fn compute_club_recipe_sha256(recipe: &ClubRecipe) -> Result<String, AuditError> {
    #[derive(Serialize)]
    struct CanonicalPayload<'a> {
        schema_version: u32,
        target_model: &'a str,
        target_soc: &'a str,
        target_rom: &'a str,
        actions: &'a [ClubRecipeAction],
    }
    let payload = CanonicalPayload {
        schema_version: recipe.schema_version,
        target_model: &recipe.target_model,
        target_soc: &recipe.target_soc,
        target_rom: &recipe.target_rom,
        actions: &recipe.actions,
    };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| AuditError::Ruleset(format!("failed to serialize canonical recipe: {e}")))?;
    Ok(sha256_hex(&bytes))
}

/// Validates hash integrity and strips any BYD-Redline / SystemCore packages from a club recipe.
pub fn sanitize_club_recipe(
    recipe: &ClubRecipe,
    rules: &RuleEngine,
    profile: &DeviceProfile,
    signals_lookup: &HashMap<String, RedlineLockSignals>,
) -> Result<SanitizedClubRecipe, AuditError> {
    let expected = compute_club_recipe_sha256(recipe)?;
    if expected != recipe.canonical_sha256 {
        return Err(AuditError::Ruleset(
            "club recipe canonical_sha256 verification failed".to_owned(),
        ));
    }

    let mut cross_device_warnings = Vec::new();
    if recipe.target_model != profile.model {
        cross_device_warnings.push(format!(
            "配方目标车型({})与本机({})不一致",
            recipe.target_model, profile.model
        ));
    }
    if recipe.target_soc != profile.soc {
        cross_device_warnings.push(format!(
            "配方目标芯片({})与本机({})不一致",
            recipe.target_soc, profile.soc
        ));
    }
    if recipe.target_rom != profile.rom_version {
        cross_device_warnings.push(format!(
            "配方目标固件({})与本机({})不一致",
            recipe.target_rom, profile.rom_version
        ));
    }

    let pkg_re = pkg_name_regex()?;
    let mut accepted_actions = Vec::new();
    let mut stripped_redline_packages = Vec::new();

    for action in &recipe.actions {
        if !pkg_re.is_match(&action.package_name) {
            return Err(AuditError::Ruleset(format!(
                "rejected suspicious non-package token in club recipe: {}",
                action.package_name
            )));
        }
        let signals = signals_lookup
            .get(&action.package_name)
            .cloned()
            .unwrap_or_default();
        let cls = rules.classify_package(&action.package_name, profile, &signals)?;
        if cls.hard_locked || matches!(cls.tier, RiskTier::BydRedline | RiskTier::SystemCore) {
            stripped_redline_packages.push(action.package_name.clone());
        } else {
            accepted_actions.push(action.clone());
        }
    }

    Ok(SanitizedClubRecipe {
        accepted_actions,
        stripped_redline_packages,
        cross_device_warnings,
    })
}
