#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CORE_DIR="$REPO_ROOT/core-rust"
JNILIBS_DIR="$REPO_ROOT/mobile-android/app/src/main/jniLibs/arm64-v8a"

SDK_DIR="${ANDROID_SDK_DIR:-}"
if [[ -z "$SDK_DIR" && -f "$REPO_ROOT/mobile-android/local.properties" ]]; then
    SDK_DIR="$(grep '^sdk.dir=' "$REPO_ROOT/mobile-android/local.properties" | head -n 1 | cut -d'=' -f2- | tr -d '\r')"
fi
if [[ -z "$SDK_DIR" || ! -d "$SDK_DIR/ndk" ]]; then
    SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/Volumes/SSD_MAC/android-sdk}}"
fi
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    ANDROID_NDK_HOME="$(ls -d "$SDK_DIR"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [[ -z "$ANDROID_NDK_HOME" || ! -d "$ANDROID_NDK_HOME" ]]; then
    echo "ERROR: Android NDK not found under $SDK_DIR/ndk" >&2
    exit 1
fi

HOST_TAG=""
for candidate in darwin-arm64 darwin-x86_64 linux-x86_64; do
    if [[ -d "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$candidate" ]]; then
        HOST_TAG="$candidate"
        break
    fi
done
if [[ -z "$HOST_TAG" ]]; then
    echo "ERROR: LLVM prebuilt dir not found in $ANDROID_NDK_HOME" >&2
    exit 1
fi

LLVM_DIR="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG"
API_LEVEL="${ANDROID_API_LEVEL:-26}"
SYSROOT_ARCH="$LLVM_DIR/sysroot/usr/lib/aarch64-linux-android"
SYSROOT_API="$SYSROOT_ARCH/$API_LEVEL"
CLANG_RT_DIR="$LLVM_DIR/lib/clang/19/lib/linux"
if [[ ! -d "$CLANG_RT_DIR" ]]; then
    CLANG_RT_DIR="$(ls -d "$LLVM_DIR"/lib/clang/*/lib/linux 2>/dev/null | head -n 1)"
fi

CLANG_BIN="$LLVM_DIR/bin/aarch64-linux-android${API_LEVEL}-clang"
WRAPPER_SCRIPT=""
cleanup() {
    if [[ -n "$WRAPPER_SCRIPT" && -f "$WRAPPER_SCRIPT" ]]; then
        rm -f "$WRAPPER_SCRIPT"
    fi
}
trap cleanup EXIT

export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
if [[ -z "${ORT_LIB_PATH:-}" ]]; then
    CACHED_ORT_DIR="$(ls -d "$HOME"/Library/Caches/ort.pyke.io/dfbin/aarch64-linux-android/*/ 2>/dev/null | head -n 1 || true)"
    if [[ -n "$CACHED_ORT_DIR" && -f "${CACHED_ORT_DIR}libonnxruntime.a" ]]; then
        export ORT_LIB_PATH="${CACHED_ORT_DIR%/}"
    fi
fi
if [[ -x "$CLANG_BIN" ]]; then
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG_BIN"
    export CC_aarch64_linux_android="$CLANG_BIN"
    export CXX_aarch64_linux_android="${CLANG_BIN}++"
    export AR_aarch64_linux_android="$LLVM_DIR/bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
else
    # Minimal NDK sysroot + ld.lld fallback (avoids downloading unused host IDEs/debuggers).
    WRAPPER_SCRIPT="$(mktemp /tmp/pg-lld-wrapper.XXXXXX.sh)"
    cat >"$WRAPPER_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
filtered=()
skip_next=0
for arg in "\$@"; do
    if [[ "\$skip_next" -eq 1 ]]; then
        skip_next=0
        continue
    fi
    if [[ "\$arg" == "-flavor" ]]; then
        skip_next=1
        continue
    fi
    filtered+=("\$arg")
done
exec "$LLVM_DIR/bin/ld.lld" \\
  --eh-frame-hdr \\
  -m aarch64linux \\
  -z now -z relro -z max-page-size=16384 \\
  -L"$SYSROOT_API" \\
  -L"$SYSROOT_ARCH" \\
  -L"$CLANG_RT_DIR/aarch64" \\
  -L"$CLANG_RT_DIR" \\
  "$SYSROOT_API/crtbegin_so.o" \\
  "\${filtered[@]}" \\
  "$CLANG_RT_DIR/libclang_rt.builtins-aarch64-android.a" \\
  "$CLANG_RT_DIR/aarch64/libunwind.a" \\
  -lc -lm -ldl \\
  "$SYSROOT_API/crtend_so.o"
EOF
    chmod +x "$WRAPPER_SCRIPT"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$WRAPPER_SCRIPT"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C linker-flavor=ld.lld"
fi

echo "Building core-rust for aarch64-linux-android using $CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
cd "$CORE_DIR"
cargo build --release --offline --target aarch64-linux-android --lib

mkdir -p "$JNILIBS_DIR"
cp "$CORE_DIR/target/aarch64-linux-android/release/libphishguard_core.so" "$JNILIBS_DIR/libphishguard_core.so"
cp "$SYSROOT_ARCH/libc++_shared.so" "$JNILIBS_DIR/libc++_shared.so"

if [[ -x "$LLVM_DIR/bin/llvm-strip" ]]; then
    "$LLVM_DIR/bin/llvm-strip" --strip-unneeded "$JNILIBS_DIR/libphishguard_core.so" "$JNILIBS_DIR/libc++_shared.so"
fi

ls -lh "$JNILIBS_DIR"
file "$JNILIBS_DIR/libphishguard_core.so" "$JNILIBS_DIR/libc++_shared.so"
