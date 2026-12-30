#!/usr/bin/env bash
# DiLinkOpt（宋享清风）自动化版本校验、本地预检与打标发布脚本 (Linux / macOS)
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "用法: $0 <版本号，如 3.2.0> [--skip-build] [--push]" >&2
  exit 1
fi

VERSION="$1"
shift
SKIP_BUILD=0
PUSH=0
for arg in "$@"; do
  case "${arg}" in
    --skip-build) SKIP_BUILD=1 ;;
    --push)       PUSH=1 ;;
    *)            echo "未知参数: ${arg}" >&2; exit 1 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAG_NAME="v${VERSION}"

cd "${REPO_ROOT}"

grep -q "versionName = \"${VERSION}\"" android-app/app/build.gradle.kts || {
  echo "ERROR: android-app/app/build.gradle.kts 中的 versionName 与 ${VERSION} 不一致" >&2
  exit 1
}

python3 - "${VERSION}" <<'PY'
import json, sys, pathlib
ver = sys.argv[1]
data = json.loads(pathlib.Path("android-app/app/src/main/assets/changelog_zh.json").read_text(encoding="utf-8"))
rel = next((r for r in data["releases"] if r["version_name"] == ver), None)
if not rel:
    raise SystemExit(f"ERROR: changelog_zh.json 中缺少版本 {ver}")
cat_map = {"feat": "[新功能]", "opt": "[优化]", "sec": "[安全与修复]"}
lines = [
    f"## DiLinkOpt（宋享清风）v{ver}",
    "",
    f"> **{rel['title_plain']}** (`{rel['release_date']}`)",
    "",
    "### 本次更新亮点",
]
for item in rel["items"]:
    lines.append(f"- **{cat_map.get(item['category'], '[变更]')}** {item['plain']}")
    lines.append(f"  - *极客细节*: `{item['geek']}`")
pathlib.Path("dist").mkdir(exist_ok=True)
pathlib.Path("dist/RELEASE_NOTES.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"版本对齐校验 PASS: v{ver} ({rel['title_plain']})")
PY

if [[ "${SKIP_BUILD}" != "1" ]]; then
  DILINKOPT_VERSION="${VERSION}" "${REPO_ROOT}/scripts/build-all.sh"
fi

if ! git rev-parse "${TAG_NAME}" >/dev/null 2>&1; then
  git tag -a "${TAG_NAME}" -m "Release ${TAG_NAME}"
  echo "已创建 Annotated Tag: ${TAG_NAME}"
fi

if [[ "${PUSH}" == "1" ]]; then
  git push origin main
  git push origin "${TAG_NAME}"
  echo "已推送 main 与 ${TAG_NAME}，GitHub Actions 自动发布流水线已触发！"
else
  echo "预检完成！执行 'git push origin main && git push origin ${TAG_NAME}' 即可触发自动发布。"
fi
