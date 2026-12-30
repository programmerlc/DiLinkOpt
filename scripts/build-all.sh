#!/usr/bin/env bash
# DiLinkOpt（宋享清风）Linux / macOS / GitHub Actions 一键全量构建与质量门禁脚本
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
VERSION="${DILINKOPT_VERSION:-3.2.1}"
SKIP_RUST_TESTS="${SKIP_RUST_TESTS:-0}"
SKIP_ANDROID_TESTS="${SKIP_ANDROID_TESTS:-0}"

step() {
  printf "\n==> %s\n" "$1"
}

cd "${REPO_ROOT}"

step "核验基础工具链版本"
rustc --version
cargo --version
cargo ndk --version
java -version

if [[ "${SKIP_RUST_TESTS}" != "1" ]]; then
  step "运行 Rust 全仓 Clippy (-D warnings) 与单元测试"
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
fi

step "编译同源命令行工具 dilinkopt-cli (Release)"
cargo build --release -p dilinkopt-cli

step "交叉编译 Android arm64-v8a libdilinkopt_ffi.so (API 31, android-full)"
JNI_OUT="${REPO_ROOT}/android-app/app/src/main/jniLibs"
mkdir -p "${JNI_OUT}"
cargo ndk -t arm64-v8a -P 31 -o "${JNI_OUT}" build --release --lib -p dilinkopt-ffi --features android-full

SO_PATH="${JNI_OUT}/arm64-v8a/libdilinkopt_ffi.so"
test -f "${SO_PATH}"
SO_BYTES=$(wc -c < "${SO_PATH}")
printf "已编出 libdilinkopt_ffi.so: %s bytes\n" "${SO_BYTES}"
if (( SO_BYTES > 5033164 )); then
  echo "ERROR: libdilinkopt_ffi.so exceeds 4.8 MB hard budget" >&2
  exit 1
fi

step "校验 libdilinkopt_ffi.so 16KB 页对齐、Build-ID 与零 jemalloc"
NDK_HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
NDK_BIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${NDK_HOST_TAG}/bin"
if [[ -x "${NDK_BIN}/llvm-readelf" ]]; then
  "${NDK_BIN}/llvm-readelf" -l "${SO_PATH}" | grep "LOAD" | while read -r line; do
    if [[ "${line}" != *"0x4000"* ]]; then
      echo "ERROR: ELF LOAD segment is not 16KB aligned: ${line}" >&2
      exit 1
    fi
  done
  NOTES="$("${NDK_BIN}/llvm-readelf" -n "${SO_PATH}")"
  if [[ "${NOTES}" != *"NT_GNU_BUILD_ID"* ]]; then
    echo "ERROR: NT_GNU_BUILD_ID missing from ${SO_PATH}" >&2
    exit 1
  fi
  NM_OUT="$("${NDK_BIN}/llvm-nm" -D "${SO_PATH}")"
  if echo "${NM_OUT}" | grep -qi "jemalloc"; then
    echo "ERROR: forbidden jemalloc symbol detected" >&2
    exit 1
  fi
  echo "ELF 16KB 页对齐 / Build-ID / 零 jemalloc 全部 PASS"
fi

step "生成 UniFFI 0.33.0 Kotlin 绑定"
cargo build -p dilinkopt-ffi --lib
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
if [[ "$(uname -s)" == "Darwin" ]]; then
  HOST_CDYLIB="${TARGET_DIR}/debug/libdilinkopt_ffi.dylib"
else
  HOST_CDYLIB="${TARGET_DIR}/debug/libdilinkopt_ffi.so"
fi
cargo run -p dilinkopt-ffi --bin uniffi-bindgen -- generate \
  --library "${HOST_CDYLIB}" \
  --language kotlin \
  --out-dir "${REPO_ROOT}/android-app/app/src/main/kotlin"

step "构建 Android 15.6 寸车机端 APK (Debug + Release)"
pushd "${REPO_ROOT}/android-app" >/dev/null
chmod +x ./gradlew
GRADLE_TASKS=("assembleDebug" "assembleRelease")
if [[ "${SKIP_ANDROID_TESTS}" != "1" ]]; then
  GRADLE_TASKS=("testDebugUnitTest" "${GRADLE_TASKS[@]}")
fi
./gradlew "${GRADLE_TASKS[@]}" --no-daemon
popd >/dev/null

RELEASE_DIR="${REPO_ROOT}/android-app/app/build/outputs/apk/release"
DEBUG_APK="${REPO_ROOT}/android-app/app/build/outputs/apk/debug/app-debug.apk"
if [[ -f "${RELEASE_DIR}/app-release.apk" ]]; then
  FINAL_RELEASE="${RELEASE_DIR}/app-release.apk"
  IS_SIGNED=1
else
  FINAL_RELEASE="${RELEASE_DIR}/app-release-unsigned.apk"
  IS_SIGNED=0
fi
test -f "${FINAL_RELEASE}"
APK_BYTES=$(wc -c < "${FINAL_RELEASE}")
printf "已编出 Release APK: %s bytes (signed=%s)\n" "${APK_BYTES}" "${IS_SIGNED}"
if (( APK_BYTES > 9961472 )); then
  echo "ERROR: Release APK exceeds 9.5 MB hard ceiling" >&2
  exit 1
fi

step "运行 zipalign -c -P 16 4 与 aapt2 Manifest 安全门禁"
BUILD_TOOLS="${ANDROID_HOME}/build-tools/35.0.0"
"${BUILD_TOOLS}/zipalign" -c -P 16 4 "${FINAL_RELEASE}"
PERMS="$("${BUILD_TOOLS}/aapt2" dump permissions "${FINAL_RELEASE}")"
if [[ "${PERMS}" != *"QUERY_ALL_PACKAGES"* ]]; then
  echo "ERROR: QUERY_ALL_PACKAGES permission missing from Release APK" >&2
  exit 1
fi
if echo "${PERMS}" | grep -Eq "android\.permission\.CAMERA|BIND_ACCESSIBILITY_SERVICE"; then
  echo "ERROR: forbidden permission detected in Release APK" >&2
  exit 1
fi
XML="$("${BUILD_TOOLS}/aapt2" dump xmltree "${FINAL_RELEASE}" --file AndroidManifest.xml)"
if echo "${XML}" | grep -Eq "EmojiCompatInitializer|ProcessLifecycleInitializer"; then
  echo "ERROR: forbidden AndroidX hidden initializer detected" >&2
  exit 1
fi
echo "zipalign 16KB 与 aapt2 权限安全门禁全部 PASS"

step "归集发布产物至 dist/ 并生成 SHA256SUMS.txt"
mkdir -p "${DIST_DIR}"
if [[ "${IS_SIGNED}" == "1" ]]; then
  cp -f "${FINAL_RELEASE}" "${DIST_DIR}/DiLinkOpt-v${VERSION}-arm64.apk"
else
  cp -f "${FINAL_RELEASE}" "${DIST_DIR}/DiLinkOpt-v${VERSION}-arm64-unsigned.apk"
fi
if [[ -f "${DEBUG_APK}" ]]; then
  cp -f "${DEBUG_APK}" "${DIST_DIR}/DiLinkOpt-v${VERSION}-arm64-debug.apk"
fi
if [[ -f "${REPO_ROOT}/target/release/dilinkopt-cli" ]]; then
  OS_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')"
  cp -f "${REPO_ROOT}/target/release/dilinkopt-cli" "${DIST_DIR}/dilinkopt-cli-v${VERSION}-${OS_TAG}-x86_64"
fi

pushd "${DIST_DIR}" >/dev/null
rm -f SHA256SUMS.txt
sha256sum * > SHA256SUMS.txt
ls -lh
popd >/dev/null
