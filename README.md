# InfinityLock

InfinityLock attempts to gain temporary root on the supported Vivo X200 Ultra
(PD2454), then loads KernelSU. On OriginOS 7 17.2.14.8 it uses
CVE-2026-99491 + CVE-2026-98499; older accepted builds use CVE-2026-98260.
It requires Shizuku to run the exploit with shell access and the official
KernelSU Manager to be installed for KernelSU's manager and `ksud` integration.

## What it does

1. Checks that the device's kernel and firmware match the supported build.
2. Runs the POSIX CPU timer race to obtain a privileged shell for this boot.
3. Uses the shell to discover the current boot's kernel slide, bind the
   matching KernelSU module's private function imports, and insert it with
   flags zero. Both the 17.2.14.8 (`g74f250df7ca1`) and legacy modules are
   built and staged; the native launcher selects by exact kernel pair.
4. Shows the attempt's runner log in Diagnostics.

Root is temporary and the module stays pinned until reboot. Each boot permits
one attempt. A failed attempt can leave parked exploit processes; do not kill or
reap them. Reboot to recover. The attempt can also crash or restart the phone.

A completed or refused attempt does not leave the staged payload names behind:
InfinityLock deletes the verified payloads, `ksu_stage.sh`, `ksu_slide`,
`kernelsu-p.ko`, trace/crash files, the `hkd_*` handshake files, `tempshell/`, `cve99491/`,
and the `.infinitylock` reservation once no `vvlogd` bootstrap is alive, and
again on every app start. The `ksuquery`/`ksu-status.sh` helpers are staged
only around a gate check and removed when the app is idle. The hidden-module
loaded state is kept in the private `loaded_boot` preference, so
`ksu-live.stamp` is deleted with the rest. A parked attempt keeps its files
until the user-consented reboot; the next app start after that removes the
leftovers. The app's private `attempt_boot` preference keeps the one-attempt
rule even when temporary markers are gone.

Runner logs are moved to app-private storage and the public
`/sdcard/InfinityLock/infinitylock-run-*.log` copy is deleted after a terminal
verdict or on the next start. While an attempt is parked, its log stays public
because the bootstrap is still writing it; reboot and reopen the app to archive
it. The remaining `/data/local/tmp` exposure and the tmpfs/memfd options are
documented in `docs/plans/tmp-artifact-lifecycle.md`.

Auto-root is optional. When enabled, InfinityLock starts at boot, waits for
Shizuku, then makes one checked attempt. It does not retry or reboot the phone.

## Never write to protected partitions

A temporary root shell is not permission to modify the system. On this device
the system partitions (`system`, `system_ext`, `vendor`, `product`, `odm`) and
the boot chain (`boot`, `init_boot`, `vbmeta`, `vbmeta_system`) are
write-protected and verified. Do not:

- remount any of them read-write, including `adb remount` or
  `mount -o rw,remount /` — a successful remount can allow subsequent
  commands to modify them;
- `dd`, `cp`, or flash an image into them, or patch files inside them
  (`build.prop`, init scripts, framework jars, APKs on `/system`);
- disable dm-verity, vbmeta verification, or verified boot to make a write stick.

Modifying a verified partition can cause AVB or dm-verity checks to fail and
prevent the device from booting. Use the root shell to run tools and inspect
the system, not to edit partitions. If any guide tells you to rw-remount a
partition on this phone, ignore it.

## Supported device and software

- Device: Vivo X200 Ultra, model V2454A, product PD2454.
- OS: OriginOS 7 / Android 17. Accepted exact product-version/kernel pairs:
  - `PD2454_A_17.2.14.8.W10` with `6.6.127-android15-8-g74f250df7ca1-abogki587457014-4k`.
  - `PD2454_A_17.2.13.3.W10` with `6.6.127-android15-8-gd489d4ad2a70-abogki567717946-4k`.
  - `PD2454_A_17.2.12.0.W10` with `6.6.127-android15-8-gd489d4ad2a70-abogki567717946-4k`.
  - `PD2454_A_17.2.11.5.W10` with `6.6.127-android15-8-gd489d4ad2a70-abogki567717946-4k`.
  - `PD2454_A_17.2.10.6.W10` with `6.6.127-android15-8-g3b723d0e8507-abogki558056638-4k`.

The app refuses other kernel or firmware builds. A listed module alone does not
confirm that KernelSU is Live or that Manager can grant root. Verify its status
in KernelSU Manager after the attempt.

The manager library, timer bootstrap, function binder, insertion helper, and
KernelSU module are built from pinned sources by `build-payload.sh` and GitHub
Actions. The app does not store those generated binaries in the repository.
Payload sources: [PD2454 KernelSU runner](https://github.com/kailashrs/pd2454-kernelsu-runner)
and [the hardening branch of your KernelSU fork](https://github.com/kailashrs/KernelSU/tree/codex/pd2454-hardening).

The runner source pin is `5fae5e19f7e4be00b60a4713b89423527c0d9f39`
(new `src/realcred/runner.c` for 17.2.14.8 plus the retained legacy
`src/timer/timer.c`, a dual-target `ksupatch`, an optional-BTF rename
pass for stripped module images, and UDP spray recycling that keeps the
kmalloc-2k slab alive across pad-chain retriggers).

The KernelSU source pin is `070efd59b2b9f69ff8ee446690f7a04c13ff922a`.
Its hardening removes the blanket app_zygote policy deny and instead makes
the SELinux context, access and attr/current handlers rewrite KernelSU-owned
type components in place to equal-length absent types before the native
parser runs, preserving stock EINVAL behavior and timing. App readers get a
stock-initial SELinux status page, app-triggered AVC audit records naming
KernelSU SIDs are suppressed, quiet-mode diagnostics drop the project-name
prefix, module metadata avoids out-of-tree taint, and the built module omits
its `.BTF` section so no `/sys/kernel/btf/<name>` entry appears. ThreatCast's
`app_zygote` preload probe and broader DirtySepolicy/Duck-style oracles see
a stock SELinux view without losing app_zygote's stock permissions.
`KSU_QUIET`, `KSU_HIDE_MODULE`, and `KSU_HIDE_SELINUX_ORACLE` are enabled.
Each built APK contains `payload/provenance.json` with the source commits,
patch digest, build options, and hashes of all staged payloads.

Loaded-state checks accept a live module-list entry or a successful root-side
`ksuquery`, under either the stock or the binder-renamed module identity. When Shizuku runs as UID 2000, the gated query is unavailable;
the check instead accepts the current-boot `ksu-live.stamp` written by the
runner after its root-side query succeeds. Stale stamps and modules still
initializing are not accepted as successful loads. The same check runs in
the final native launch gate. The query and status helpers are staged and
hash-verified before status checks; no bootstrap runs during a status refresh.
If the current-boot stamp is manually deleted, an unprivileged service loses
that loaded-state evidence. A bounded `su -c ksuquery` can recover visibility
when shell already has root access; denied or unavailable root access does not
count as successful detection. The app also saves its attempt's boot UUID in
private preferences, so deleting temporary markers does not enable a second
attempt from the same app installation in that boot.

The raw slide is written to `/data/local/tmp/ksu_slide` during an attempt and
removed by the post-verdict/next-start cleanup. It is never rewritten by staging
or status checks, and its presence never counts as loaded-state evidence. The
slide still belongs to one boot and one kernel. Awgpatch needs no
hardening-specific change; its separate slide record must still match the
running boot and kernel before loading the VPN module.

Debug logging is off by default. Enable it from the menu to add separate kernel/crash snapshots and trace files on the next attempt. The runner log is retained in app-private storage; its public copy is removed after the attempt.
