#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd)
RUNNER_REPO=${RUNNER_REPO:-https://github.com/kailashrs/pd2454-kernelsu-runner.git}
KERNELSU_REPO=${KERNELSU_REPO:-https://github.com/kailashrs/KernelSU.git}
RUNNER_REF=${RUNNER_REF:-42f2ee6782c69a9f4b704aa773f85dd5cd9ff492}
KERNELSU_REF=${KERNELSU_REF:-070efd59b2b9f69ff8ee446690f7a04c13ff922a}
DDK_IMAGE=${DDK_IMAGE:-ghcr.io/ylarod/ddk-min@sha256:51159bc935c75a282fc65bc87e02f16bd098d1cdf55dc558c4fdd0fcf7a132e2}
MANAGER_URL=https://github.com/tiann/KernelSU/releases/download/v3.3.1/KernelSU_v3.3.1_32680-release.apk
MANAGER_SHA256=b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450
KSUD_SHA256=4f7d5fd65631915ea579ff406bd9cbe58217f2c91dac6527f5b2f28ad4508171
PAYLOADS=(ic98260 ic98260-legacy ksupatch insmodf ksuquery ksu_exposure_probe ksu-status.sh ksud kernelsu.ko kernelsu-legacy.ko run.sh)
python3 "$SCRIPT_DIR/tests/test_loaded_state.py"
: "${NDK:?Set NDK to an installed Android NDK r29}"
case "$(uname -s)" in Darwin) NDK_HOST=darwin-x86_64;; Linux) NDK_HOST=linux-x86_64;; *) exit 1;; esac
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$NDK_HOST/bin"
CC="$TOOLCHAIN/aarch64-linux-android35-clang"
STRIP="$TOOLCHAIN/llvm-strip"
[ -x "$CC" ] && [ -x "$STRIP" ] || { echo "NDK r29 toolchain missing: $TOOLCHAIN" >&2; exit 1; }
# Keep bind mounts under the checkout: macOS Docker VMs may not share TMPDIR.
WORK=$(mktemp -d "$SCRIPT_DIR/.payload-build.XXXXXX")
trap 'python3 -c "import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$WORK"' EXIT
mkdir -p "$WORK/payload"
git clone --quiet "$RUNNER_REPO" "$WORK/runner"
git -C "$WORK/runner" checkout --quiet "$RUNNER_REF"
RUNNER_COMMIT=$(git -C "$WORK/runner" rev-parse HEAD)
git clone --quiet "$KERNELSU_REPO" "$WORK/kernelsu"
git -C "$WORK/kernelsu" checkout --quiet "$KERNELSU_REF"
KERNELSU_COMMIT=$(git -C "$WORK/kernelsu" rev-parse HEAD)
# The kernel source pin carries the extended hardening: quiet pr_fmt prefix,
# in-place SELinux type rewriting for context/access/attr-current, a stock
# status-page kretprobe, app-triggered AVC SID suppression, in-tree modinfo
# metadata and a build-time BTF strip.  The former quiet-shell-init.patch
# carry stays retired; test_quiet_init.py still compiles the real call site to
# prove quiet mode drops it.
python3 "$SCRIPT_DIR/tests/test_quiet_init.py" "$WORK/kernelsu"
python3 "$WORK/runner/tests/test_child_logging.py"
python3 "$WORK/runner/tests/test_debug_logging.py"
"$CC" -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie -Wall -Wextra \
  -I"$WORK/runner/src/realcred" "$WORK/runner/src/realcred/runner.c" -o "$WORK/payload/ic98260" -pthread \
  -Wl,--gc-sections -Wl,-z,norelro
"$CC" -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie -Wall -Wextra \
  -I"$WORK/runner/src/timer" "$WORK/runner/src/timer/timer.c" -o "$WORK/payload/ic98260-legacy" -pthread \
  -Wl,--gc-sections -Wl,-z,norelro
"$CC" -O2 -static -Wall -Wextra "$WORK/runner/src/ksupatch.c" -o "$WORK/payload/ksupatch"
"$CC" -O2 -static -Wall -Wextra "$WORK/runner/src/insmodf.c" -o "$WORK/payload/insmodf"
for helper in ksuquery ksu_exposure_probe; do
  "$CC" -O2 -static -Wall -Wextra "$WORK/runner/src/$helper.c" -o "$WORK/payload/$helper"
done
for binary in ic98260 ic98260-legacy ksupatch insmodf ksuquery ksu_exposure_probe; do "$STRIP" "$WORK/payload/$binary"; done
curl --fail --location --silent --show-error "$MANAGER_URL" -o "$WORK/manager.apk"
echo "$MANAGER_SHA256  $WORK/manager.apk" | shasum -a 256 -c -
unzip -p "$WORK/manager.apk" lib/arm64-v8a/libksud.so > "$WORK/payload/ksud"
echo "$KSUD_SHA256  $WORK/payload/ksud" | shasum -a 256 -c -
docker run --rm --platform linux/amd64 -v "$WORK:/build" "$DDK_IMAGE" /bin/bash -lc '
set -euo pipefail
KDIR=/opt/ddk/kdir/android15-6.6
build_one() {
  TARGET="$1"; OUT="$2"
  echo "$TARGET" > "$KDIR/include/config/kernel.release"
  echo "#define UTS_RELEASE \"$TARGET\"" > "$KDIR/include/generated/utsrelease.h"
  make -C "$KDIR" M=/build/kernelsu/kernel ARCH=arm64 LLVM=1 clean >/dev/null 2>&1 || true
  make -C "$KDIR" M=/build/kernelsu/kernel ARCH=arm64 LLVM=1 CONFIG_KSU=m CONFIG_KSU_NO_TEXT_POKE=y CONFIG_KSU_SELF_RESOLVED_DATA=y CONFIG_KSU_QUIET=y CONFIG_KSU_HIDE_MODULE=y CONFIG_KSU_HIDE_SELINUX_ORACLE=y KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2680 GIT=/bin/false KBUILD_MODPOST_WARN=1 KSU_NEW_DCACHE_FLUSH=1 -j2 modules
  # Drop debug info and the optional module BTF section so the kernel creates
  # no /sys/kernel/btf/<name> entry for the hidden module.
  llvm-strip --strip-debug /build/kernelsu/kernel/kernelsu.ko -o "/tmp/$OUT"
  llvm-objcopy --remove-section=.BTF "/tmp/$OUT" "/build/payload/$OUT"
}
build_one 6.6.127-android15-8-g74f250df7ca1-abogki587457014-4k kernelsu.ko
build_one 6.6.127-android15-8-gd489d4ad2a70-abogki567717946-4k kernelsu-legacy.ko
'
for module in kernelsu.ko kernelsu-legacy.ko; do
  python3 "$SCRIPT_DIR/tests/check_hardening_module.py" --nm "$TOOLCHAIN/llvm-nm" \
      --census "$SCRIPT_DIR/tests/device_modules.txt" \
      --rename-header "$WORK/runner/src/ksrename.h" "$WORK/payload/$module"
done
# Check that the freshly built modules still satisfy the pinned binder's ELF,
# ABI and symbol guards before generating an APK from them.
clang -O1 -g -fsanitize=address,undefined -Wall -Wextra "$WORK/runner/src/ksupatch.c" -o "$WORK/ksupatch-host"
for module in kernelsu.ko kernelsu-legacy.ko; do
  python3 "$WORK/runner/tests/test_binder.py" "$WORK/payload/$module" "$WORK/ksupatch-host"
done
mkdir -p "$SCRIPT_DIR/app/src/main/assets/payload"
install -m 0644 "$SCRIPT_DIR/native/run.sh" "$WORK/payload/run.sh"
install -m 0644 "$SCRIPT_DIR/native/ksu-status.sh" "$WORK/payload/ksu-status.sh"
for binary in "${PAYLOADS[@]}"; do
  install -m 0644 "$WORK/payload/$binary" "$SCRIPT_DIR/app/src/main/assets/payload/$binary"
done
python3 - "$SCRIPT_DIR" "$WORK/payload" "$RUNNER_COMMIT" "$KERNELSU_COMMIT" "$DDK_IMAGE" "${PAYLOADS[@]}" <<'PY2'
from pathlib import Path
import hashlib,json,re,sys
root,built=Path(sys.argv[1]),Path(sys.argv[2])
names=sys.argv[6:]
manifest=root/'app/src/main/kotlin/dev/kailashrs/infinitylock/engine/Payload.kt'
text=manifest.read_text()
plain='enum class Payload(val asset: String, val remoteName: String)'
with_hash='enum class Payload(val asset: String, val remoteName: String, val sha256: String)'
if text.count(plain) == 1:
    text=text.replace(plain, with_hash, 1)
elif text.count(with_hash) != 1:
    raise SystemExit('Unexpected Payload enum declaration')
for name in names:
    digest=hashlib.sha256((built/name).read_bytes()).hexdigest()
    # match the entry by asset path; keep whatever remoteName it declares
    # (the exploit stages under an alias, e.g. ic98260 -> vvlogd)
    pattern = r'("payload/' + re.escape(name) + r'",\s*"[^"]*")(?:,\s*"[0-9a-f]{64}")?'
    text,count=re.subn(pattern,lambda match: match.group(1) + ', "' + digest + '"',text)
    if count != 1: raise SystemExit(f'Payload.kt entry missing or duplicated: {name}')
manifest.write_text(text)
provenance={
    'runner_commit':sys.argv[3], 'kernelsu_commit':sys.argv[4], 'ddk_image':sys.argv[5],
    'kernel_release':'6.6.127-android15-8-g74f250df7ca1-abogki587457014-4k',
    'legacy_kernel_release':'6.6.127-android15-8-gd489d4ad2a70-abogki567717946-4k',
    'hardening':{'quiet':True,'hide_module':True,'hide_selinux_oracle':True},
    'payload_sha256':{name:hashlib.sha256((built/name).read_bytes()).hexdigest() for name in names},
}
(root/'app/src/main/assets/payload/provenance.json').write_text(json.dumps(provenance,indent=2)+'\n')
for name in names:
    print(name,hashlib.sha256((built/name).read_bytes()).hexdigest())
PY2
