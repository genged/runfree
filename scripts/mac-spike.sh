#!/usr/bin/env bash
set -euo pipefail

# The macOS phase M spike, M0 (VM runtime plan phase M; spec §18, D39, D40).
# Two steps, so the Mac session is short:
#
#   scripts/mac-spike.sh bundle            on Linux, after `make vm-parts-darwin-arm64`:
#                                          packs the darwin-arm64 guest parts and a
#                                          blank ext4 disk into dist/mac-spike-bundle.tgz
#   scripts/mac-spike.sh run <bundle.tgz> <sha256>
#                                          on an Apple Silicon Mac, from a repo
#                                          checkout with `pnpm install` done: builds and
#                                          signs rf-vz, boots guests, prints a
#                                          PASS/FAIL/INFO summary to paste back
#
# Mac prerequisites (official sources only): macOS 13 or later on Apple
# Silicon (named virtio console ports need 13; 14 or later preferred); the
# Xcode Command Line Tools (`xcode-select --install`, for swiftc and
# codesign); Node 24 and pnpm as the repo pins them. No Rust, Homebrew,
# Docker or mkfs.ext4 needed on the Mac (rf-vz is also the lock helper).
#
# What it checks, by M0 item of the plan (each result line names its item):
#   M0-sign     rf-vz builds, ad-hoc signs with the hardened runtime and its
#               entitlements; which VM entitlement the framework needs
#               (virtualization vs hypervisor, D40 question)
#   M0-sandbox  App Sandbox is active and has no network: an outbound TCP
#               connect and a TCP listen both denied, from inside rf-vz
#   M0-files    what App Sandbox lets the launcher read and bind outside its
#               container (parts folder, VM folder), with and without
#               temporary file exceptions
#   M0-boot     the arm64 Image + Runfree initramfs boot to `[init] LOCKED`
#   M0-mux      the same mux over the framework's named console ports:
#               sync, exec in an aarch64 guest, port names, reconnect
#   M0-disk     virtio-blk order, read-only flag, serial (blockDeviceIdentifier)
#   M0-share    virtiofs: one tag with two folders, ownership host uid vs
#               guest uid 1000, read-only folder refuses writes
#   M0-stop     SIGTERM stops the VM; SIGKILL of rf-vz leaves no VM process
#   M0-clone    an APFS clone (`cp -c`) as the per-session disk copy (the
#               framework has no snapshot layer)
#   M0-launchd  rf-vz started by launchd in the user's session boots
#   M0-sunpath  this user's worst-case VM socket path fits 103 bytes
#   M1-proxy    the arm64 proxy image boots read-only under the framework
#               (`rf.role=proxy`) to the arm64 proxy's `vm-entry`, whose
#               control `hello` names the binary inside the image (D2)
#   M1-clone    `rf-vz clone` (clonefile(2)) makes the per-session disk: a
#               clone of a small image costs almost no free space, writes to
#               it leave the image unchanged, an existing target is refused,
#               and a volume that is not APFS (an ExFAT disk image in the work
#               folder) is refused with ENOTSUP
#   M1-release  the release build of rf-vz (build.sh without RF_VZ_SPIKE=1)
#               has no probe mode: `rf-vz probe` is refused as an unknown mode
#               (review S10); every other variant here is a spike build
#   M1-lock     `rf-vz lock` (the release build) as the project daemon's
#               lock helper: busy exit 75, lsof lists the rf-vz holder whose
#               parent is the daemon, reclaim when the daemon dies
#
#   scripts/mac-spike.sh clone             on the Mac: only the M1-clone checks
#                                          and the real-clone unit test, plus the
#                                          M1-lock checks and the real rf-vz lock
#                                          unit tests (builds rf-vz; no bundle, no
#                                          VM). Writes less
#                                          than 100 MB, all in its own /tmp
#                                          folder, and removes the image files
#   scripts/mac-spike.sh vm-suite <bundle.tgz> <sha256>
#                                          on the Mac: completes the bundle's parts
#                                          with the release rf-vz
#                                          (scripts/vm-parts-darwin-host.ts), then
#                                          make test-runtime-vm-mac against them and
#                                          the bundle's agent test image; removes the
#                                          parts copy and image after, keeps the logs
# Not covered (needs more M1 work): the dialer and the proxy VM lifecycle
# (projectd on macOS), VSERPORT_CHANGE (no QMP on the framework).

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/.." && pwd)"
version="$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "${repo}/package.json" | head -n 1)"
cmdline="console=hvc0 root=/dev/vda rw rdinit=/init panic=-1 lockdown=confidentiality quiet"

die() {
  printf 'mac-spike: %s\n' "$*" >&2
  exit 1
}

bundle() {
  local parts="${repo}/dist/vm-parts-darwin-arm64/libexec/runfree/${version}"
  local out="${repo}/dist/mac-spike"
  [ -f "${parts}/SHA256SUMS" ] || die "no darwin-arm64 parts in ${parts}: run make vm-parts-darwin-arm64 first"
  (cd "${parts}" && sha256sum --quiet -c SHA256SUMS) || die "${parts} does not match its SHA256SUMS"
  command -v mkfs.ext4 >/dev/null 2>&1 || die "mkfs.ext4 not found (install e2fsprogs from your distribution)"
  command -v unsquashfs >/dev/null 2>&1 || die "unsquashfs not found (install squashfs-tools from your distribution)"
  rm -rf "${out}"
  mkdir -p "${out}"
  cp -R "${parts}" "${out}/parts"
  mkfs.ext4 -q -F -E root_owner=0:0 "${out}/blank.ext4" 64M
  gzip -n -9 "${out}/blank.ext4"
  # The macOS VM suite's agent test image (vm-suite mode; make vm-test-image-darwin-arm64).
  (cd "${repo}" && pnpm exec tsx scripts/vm-test-image.ts "${out}/agent-test.ext4") >/dev/null
  gzip -n -9 "${out}/agent-test.ext4"
  # The build label the proxy VM's hello must name: the binary inside the image (D2).
  printf 'sha256:%s\n' "$(unsquashfs -cat "${out}/parts/proxy.squashfs" app/proxy/runfree-proxy | sha256sum | cut -d' ' -f1)" > "${out}/proxy-build"
  # The real runfree binary for macOS (release settings: bun-darwin-arm64,
  # developer switches off), so the dialer tests run `runfree runtime dialer`
  # under the sandbox, not a node stand-in. Cross-compiled here by the pinned
  # Bun (bunw); the Mac signs it ad hoc (macos-code-signing.sh sign-local).
  # It carries the tree's parts manifest module as it is: the dialer reads no parts.
  local bun_cwd
  bun_cwd="$(mktemp -d)"
  (cd "${repo}" && pnpm build:runtime >/dev/null && pnpm run generate:assets >/dev/null) || die "build:runtime or generate:assets failed"
  (cd "${bun_cwd}" && "${repo}/bunw" build "${repo}/packages/cli/src/cli.ts" --compile --define RUNFREE_DEV_SWITCHES=false --target bun-darwin-arm64 --outfile "${out}/runfree" >/dev/null) \
    || { rm -rf "${bun_cwd}"; die "the darwin-arm64 runfree build failed"; }
  rm -rf "${bun_cwd}"
  gzip -n -9 "${out}/runfree"
  (cd "${out}" && sha256sum blank.ext4.gz agent-test.ext4.gz runfree.gz proxy-build > BUNDLE.SHA256SUMS && sha256sum parts/SHA256SUMS >> BUNDLE.SHA256SUMS)
  tar -C "${repo}/dist" -czf "${repo}/dist/mac-spike-bundle.tgz" mac-spike
  printf 'bundle: %s\n' "${repo}/dist/mac-spike-bundle.tgz"
  printf 'sha256: %s\n' "$(sha256sum "${repo}/dist/mac-spike-bundle.tgz" | cut -d' ' -f1)"
  printf 'parts SHA256SUMS:\n'
  cat "${parts}/SHA256SUMS"
}

# ------------------------------------------------------------------ Mac run

summary=""
note() {
  # note <PASS|FAIL|INFO> <item> <text>
  summary="${summary}$1 $2 $3
"
  printf '%s %s %s\n' "$1" "$2" "$3"
}

wait_init_line() {
  # wait_init_line <console log> <seconds>: prints the first [init] line, 0 if LOCKED
  # (the hvc0 console writes CRLF line endings, so the CR is stripped)
  local log="$1" left="$2" line=""
  while [ "${left}" -gt 0 ]; do
    line="$(grep -a -m 1 '^\[init\] ' "${log}" 2>/dev/null | tr -d '\r' || true)"
    [ -n "${line}" ] && break
    sleep 1
    left=$((left - 1))
  done
  printf '%s' "${line:-(no [init] line)}"
  [ "${line}" = "[init] LOCKED" ]
}

vm_processes() {
  { pgrep -f 'com.apple.Virtualization.VirtualMachine' 2>/dev/null || true; } | wc -l | tr -d ' '
}

sign_variant() {
  # sign_variant <name> <entitlements plist>: builds rf-vz into $W/bin/<name>/
  # A spike build (RF_VZ_SPIKE=1): it has the probe mode (review S10).
  local name="$1" plist="$2"
  if RF_VZ_SPIKE=1 "${repo}/packages/vm-runtime/macos/rf-vz/build.sh" "${W}/bin/${name}" "${plist}" > "${W}/bin-${name}.log" 2>&1; then
    note PASS M0-sign "rf-vz built and ad-hoc signed (${name}): $(codesign --display --entitlements - "${W}/bin/${name}/rf-vz" 2>/dev/null | grep -o 'com\.apple\.security\.[a-z.-]*' | sort -u | tr '\n' ' ')"
  else
    note FAIL M0-sign "rf-vz build or sign failed (${name}); see ${W}/bin-${name}.log: $(tail -n 3 "${W}/bin-${name}.log" | tr '\n' ' ')"
    return 1
  fi
}

release_check() {
  # The release build (no RF_VZ_SPIKE): `probe` must be an unknown mode.
  local out status=0
  if ! "${repo}/packages/vm-runtime/macos/rf-vz/build.sh" "${W}/bin/release" > "${W}/bin-release.log" 2>&1; then
    note FAIL M1-release "release build of rf-vz failed; see ${W}/bin-release.log: $(tail -n 3 "${W}/bin-release.log" | tr '\n' ' ')"
    return 0
  fi
  out="$("${W}/bin/release/rf-vz" probe 2>&1)" || status=$?
  if [ "${status}" -eq 125 ] && [ "${out}" = "rf-vz: unknown mode probe" ]; then
    note PASS M1-release "release build refuses probe: exit 125, ${out}"
  else
    note FAIL M1-release "release build: rf-vz probe gave exit ${status}: $(printf '%s' "${out}" | head -n 2 | tr '\n' ' ')"
  fi
}

lock_checks() {
  # lock_checks <rf-vz>: the M1-lock item, `rf-vz lock` (Lock.swift) as the
  # project daemon's lock helper (user decision 2026-11-29: no Rust on the
  # Mac). Busy exit 75; lsof lists the forked holder, command rf-vz, whose
  # parent is the daemon (the pid rf-vz lock exec'd); the lock is free again
  # once the daemon is killed (the holder's kqueue watch).
  local vz="$1" lock="${W}/projectd.lock" code=0 daemon held out
  if [ ! -x "${vz}" ]; then
    note FAIL M1-lock "no rf-vz at ${vz}"
    return 0
  fi
  "${vz}" lock "${lock}" -- /bin/sleep 30 &
  daemon=$!
  sleep 1
  out="$("${vz}" lock "${lock}" -- /usr/bin/true 2>&1)" || code=$?
  held="$(lsof -F pcR "${lock}" 2>/dev/null | awk '/^p/ {c = ""; r = ""} /^c/ {c = substr($0, 2)} /^R/ {r = substr($0, 2)} /^f/ {print c " " r}' | tr '\n' ';')"
  note INFO M1-lock "lsof on the lock while held (command parent): ${held}"
  if [ "${held}" = "rf-vz ${daemon};" ]; then
    note PASS M1-lock "lsof lists one holder: command rf-vz, parent the daemon (pid ${daemon})"
  else
    note FAIL M1-lock "lsof on the held lock gave '${held}', want 'rf-vz ${daemon};'"
  fi
  kill -KILL "${daemon}" 2>/dev/null || true
  wait "${daemon}" 2>/dev/null || true
  sleep 1
  if [ "${code}" -eq 75 ] && [ "${out}" = "rf-vz: ${lock} is held by another process" ] && "${vz}" lock "${lock}" -- /usr/bin/true; then
    note PASS M1-lock "rf-vz lock: second instance exits 75; the lock is free again after the daemon is killed"
  else
    note FAIL M1-lock "rf-vz lock: second instance exit ${code} (want 75): ${out}; or no reclaim after the daemon died"
  fi
  rm -f "${lock}"
}

plist() {
  # plist <file> <key=true...> [ro:<dir>]... [rw:<dir>]...
  local file="$1"
  shift
  local ro="" rw="" key
  {
    printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n'
    for key in "$@"; do
      case "${key}" in
        ro:*) ro="${ro}<string>${key#ro:}/</string>" ;;
        rw:*) rw="${rw}<string>${key#rw:}/</string>" ;;
        *) printf '  <key>%s</key>\n  <true/>\n' "${key}" ;;
      esac
    done
    [ -z "${ro}" ] || printf '  <key>com.apple.security.temporary-exception.files.absolute-path.read-only</key>\n  <array>%s</array>\n' "${ro}"
    [ -z "${rw}" ] || printf '  <key>com.apple.security.temporary-exception.files.absolute-path.read-write</key>\n  <array>%s</array>\n' "${rw}"
    printf '</dict>\n</plist>\n'
  } > "${file}"
  plutil -lint "${file}" >/dev/null
}

probe_variant() {
  # probe_variant <name> <parts dir> <vm dir>
  local name="$1" parts="$2" vmdir="$3" out
  out="$("${W}/bin/${name}/rf-vz" probe --read "${parts}/Image" --unix "${vmdir}/probe.sock" 2>&1 || true)"
  printf '%s\n' "${out}" > "${W}/probe-${name}.txt"
  note INFO M0-sandbox "${name}: $(printf '%s' "${out}" | tr '\n' ' ')"
  case "${name}" in
    plain)
      # Positive control: unsandboxed, the same calls must work, or the sandboxed denials prove nothing.
      if printf '%s' "${out}" | grep -q '^tcp-connect=allowed' && printf '%s' "${out}" | grep -q '^tcp-listen=allowed'; then
        note PASS M0-sandbox "plain (control): outbound TCP connect and TCP listen allowed without App Sandbox"
      else
        note FAIL M0-sandbox "plain (control): TCP connect or listen fails even unsandboxed (offline Mac?); the sandbox denials are not evidence"
      fi
      ;;
    *)
      # The sandbox's own refusal is EPERM; any other error (offline, firewall) proves nothing.
      if printf '%s' "${out}" | grep -q '^sandboxed=yes' && printf '%s' "${out}" | grep -q '^tcp-connect=denied (Operation not permitted)' && printf '%s' "${out}" | grep -q '^tcp-listen=denied (Operation not permitted)'; then
        note PASS M0-sandbox "${name}: App Sandbox active; outbound TCP connect and TCP listen denied with EPERM (no network entitlement)"
      else
        note FAIL M0-sandbox "${name}: want sandboxed=yes and tcp-connect, tcp-listen denied (Operation not permitted)"
      fi
      ;;
  esac
}

boot_vm() {
  # boot_vm <variant> <vm dir> <initrd> <disk args...>; sets VM_PID.
  # BOOT_EXTRA (optional) is appended to the kernel command line.
  local name="$1" vmdir="$2" initrd="$3"
  shift 3
  mkdir -p "${vmdir}"
  chmod 0700 "${vmdir}"
  "${W}/bin/${name}/rf-vz" boot --kernel "${PARTS_FOR_VARIANT}/Image" --initrd "${PARTS_FOR_VARIANT}/${initrd}" \
    --cmdline "${cmdline}${BOOT_EXTRA:-}" --cpus 2 --memory-mib 1024 \
    --port rf.ctl "${vmdir}/ctl" --port rf.net "${vmdir}/net" "$@" \
    --console-log "${vmdir}/console" > "${vmdir}/stdout" 2> "${vmdir}/stderr" &
  VM_PID=$!
}

stop_vm() {
  # stop_vm <item label>: SIGTERM, wait, record
  local label="$1" i=0 status=0
  kill -TERM "${VM_PID}" 2>/dev/null || true
  while kill -0 "${VM_PID}" 2>/dev/null && [ "${i}" -lt 10 ]; do sleep 1; i=$((i + 1)); done
  if kill -0 "${VM_PID}" 2>/dev/null; then
    kill -KILL "${VM_PID}" 2>/dev/null || true
    note FAIL M0-stop "${label}: rf-vz ignored SIGTERM for 10 s"
  fi
  wait "${VM_PID}" 2>/dev/null || status=$?
  note INFO M0-stop "${label}: rf-vz exit status ${status} after SIGTERM"
}

attach_checks() {
  # attach_checks <label> <vm dir> <args...>: the shared guest checks (scripts/arm64-guest-boot.ts --attach).
  # ATTACH_ITEM (optional, default M0-mux) is the item the result lines name.
  local label="$1" vmdir="$2" line item="${ATTACH_ITEM:-M0-mux}"
  shift 2
  (cd "${repo}" && pnpm exec tsx scripts/arm64-guest-boot.ts --attach "${vmdir}" "$@") > "${vmdir}/attach.txt" 2>&1 || true
  while IFS= read -r line; do
    case "${line}" in
      "  PASS "*) note PASS "${item}" "${label}: ${line#  PASS }" ;;
      "  FAIL "*) note FAIL "${item}" "${label}: ${line#  FAIL }" ;;
    esac
  done < "${vmdir}/attach.txt"
  grep -Eq '^  (PASS|FAIL) ' "${vmdir}/attach.txt" || note FAIL "${item}" "${label}: the attach client printed no result: $(tail -n 3 "${vmdir}/attach.txt" | tr '\n' ' ')"
}

converter_boot() {
  # converter_boot <variant> <vm dir>: boot to LOCKED, run the converter checks, stop
  local name="$1" vmdir="$2" t0 line
  mkdir -p "${vmdir}"
  cp -c "${DISK_FOR_VARIANT}" "${vmdir}/root.ext4"
  t0=$(date +%s)
  boot_vm "${name}" "${vmdir}" converter-initrd.cpio.gz --disk rw - "${vmdir}/root.ext4"
  if line="$(wait_init_line "${vmdir}/console" 60)"; then
    note PASS M0-boot "${name}: converter guest first [init] line is LOCKED after $(($(date +%s) - t0)) s"
    attach_checks "${name} converter" "${vmdir}" --kind converter --reconnect
    if [ "${name}" = plain ]; then
      # Can a sandboxed helper connect to another VM's socket outside its container (VM-CF-2 on macOS)?
      local v
      for v in strict files; do
        [ -x "${W}/bin/${v}/rf-vz" ] && note INFO M0-files "${v}: $("${W}/bin/${v}/rf-vz" probe --connect "${vmdir}/ctl" 2>&1 | grep '^connect:')"
      done
      # A guest panic must end the VM (VM-MX-10 agent case). VZ has no
      # -no-reboot: panic=-1 resets the guest and the framework boots it
      # again. The stop is the host console watcher (console.ts GUEST_END,
      # used by VzLauncher), which kills rf-vz on the panic line; this check
      # proves that line reaches the console, then acts as the watcher does.
      (cd "${repo}" && pnpm exec tsx scripts/arm64-guest-boot.ts --attach "${vmdir}" --kind converter --panic) > "${vmdir}/panic.txt" 2>&1 || true
      local i=0
      while ! tr -d '\r' < "${vmdir}/console" | grep -aq 'Kernel panic - not syncing' && [ "${i}" -lt 15 ]; do sleep 1; i=$((i + 1)); done
      if tr -d '\r' < "${vmdir}/console" | grep -aq 'Kernel panic - not syncing'; then
        sleep 3
        note INFO M0-stop "after a guest panic VZ $(tr -d '\r' < "${vmdir}/console" | grep -ac '^\[init\] ' | awk '{ print ($1 > 1) ? "rebooted the guest in place" : "did not boot the guest again (in 3 s)" }')"
        kill -KILL "${VM_PID}" 2>/dev/null || true
        i=0
        while kill -0 "${VM_PID}" 2>/dev/null && [ "${i}" -lt 5 ]; do sleep 1; i=$((i + 1)); done
        if kill -0 "${VM_PID}" 2>/dev/null; then
          note FAIL M0-stop "rf-vz survived SIGKILL after the panic line"
        else
          note PASS M0-stop "a guest panic (sysrq c) prints the panic line the host watcher stops on, and SIGKILL then ends rf-vz"
        fi
      else
        note FAIL M0-stop "no panic line on the console within 15 s of sysrq c"
      fi
    fi
    stop_vm "${name} converter"
    return 0
  fi
  note FAIL M0-boot "${name}: converter guest: ${line}; rf-vz stderr: $(tr '\n' ' ' < "${vmdir}/stderr" | cut -c1-300)"
  stop_vm "${name} converter"
  return 1
}

run() {
  local tgz="${1:?usage: mac-spike.sh run <bundle.tgz> <sha256 the bundle step printed>}"
  local want="${2:?usage: mac-spike.sh run <bundle.tgz> <sha256 the bundle step printed>}"
  [ "$(shasum -a 256 "${tgz}" | cut -d' ' -f1)" = "${want}" ] || die "${tgz} does not have the SHA-256 the bundle step printed"
  [ "$(uname -s)" = Darwin ] || die "run is for the Mac; on Linux use: scripts/mac-spike.sh bundle"
  [ "$(uname -m)" = arm64 ] || die "Apple Silicon only"
  for command in swiftc codesign plutil pnpm shasum launchctl lsof; do
    command -v "${command}" >/dev/null 2>&1 || die "missing ${command}; see the prerequisites at the top of this script"
  done
  local macos major
  macos="$(sw_vers -productVersion)"
  major="${macos%%.*}"
  [ "${major}" -ge 13 ] || die "macOS ${macos}: needs 13 or later"

  W="$(mktemp -d /tmp/rfs.XXXXXX)"
  W="$(cd "${W}" && pwd -P)"
  note INFO M0-host "macOS ${macos} ($(sw_vers -buildVersion)), $(sysctl -n machdep.cpu.brand_string), $(sysctl -n hw.memsize | awk '{print $1/1073741824 " GiB"}'); CLT $(pkgutil --pkg-info=com.apple.pkg.CLTools_Executables 2>/dev/null | sed -n 's/^version: //p'); $(swiftc --version 2>&1 | head -n 1); repo $(git -C "${repo}" rev-parse --short HEAD); work ${W}"

  # D14: device emulation runs in Apple's XPC service; record its entitlements (spec §15 residual risk).
  local xpc="/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc"
  note INFO M0-sandbox "framework VM process entitlements: $(codesign -d --entitlements - "${xpc}" 2>/dev/null | grep -o 'com\.apple\.[a-zA-Z0-9.-]*' | sort -u | tr '\n' ' ')"

  # The bundle.
  tar -C "${W}" -xzf "${tgz}"
  local B="${W}/mac-spike"
  (cd "${B}" && shasum -a 256 -c BUNDLE.SHA256SUMS >/dev/null && cd parts && shasum -a 256 -c SHA256SUMS >/dev/null) \
    && note PASS M0-parts "bundle and darwin-arm64 parts match their SHA256SUMS ($(shasum -a 256 "${B}/parts/SHA256SUMS" | cut -c1-16)...)" \
    || die "the bundle does not match its SHA256SUMS"
  gunzip "${B}/blank.ext4.gz"

  # Signing variants (D40): the shipped entitlements (virtualization only,
  # no App Sandbox; spec O9), sandbox + virtualization, the same plus
  # temporary file exceptions for this run's folders, and hypervisor only.
  plist "${W}/strict.plist" com.apple.security.app-sandbox com.apple.security.virtualization
  plist "${W}/files.plist" com.apple.security.app-sandbox com.apple.security.virtualization "ro:${B}/parts" "rw:${W}/vms"
  plist "${W}/hv.plist" com.apple.security.hypervisor
  sign_variant plain "${repo}/packages/vm-runtime/macos/rf-vz/rf-vz.entitlements" || die "rf-vz does not build; nothing else can run"
  sign_variant strict "${W}/strict.plist" || true
  sign_variant files "${W}/files.plist" || true
  sign_variant hv "${W}/hv.plist" || true
  release_check
  mkdir -p "${W}/vms"

  # App Sandbox and network.
  local v
  for v in plain strict files; do [ -x "${W}/bin/${v}/rf-vz" ] && probe_variant "${v}" "${B}/parts" "${W}/vms"; done

  # Boots: plain (does the framework boot the parts at all), then each sandboxed variant.
  local before after
  before="$(vm_processes)"
  PARTS_FOR_VARIANT="${B}/parts"
  DISK_FOR_VARIANT="${B}/blank.ext4"
  converter_boot plain "${W}/vms/plain" || true
  if [ -x "${W}/bin/hv/rf-vz" ]; then
    mkdir -p "${W}/vms/hv"
    cp -c "${B}/blank.ext4" "${W}/vms/hv/root.ext4"
    boot_vm hv "${W}/vms/hv" converter-initrd.cpio.gz --disk rw - "${W}/vms/hv/root.ext4"
    sleep 5
    if wait_init_line "${W}/vms/hv/console" 20 >/dev/null; then
      note INFO M0-sign "hypervisor-only signature also boots a VM"
    else
      note INFO M0-sign "hypervisor-only signature does not boot: $(tr '\n' ' ' < "${W}/vms/hv/stderr" | cut -c1-200)"
    fi
    stop_vm "hv"
  fi
  converter_boot files "${W}/vms/files" || true
  # strict: no file exception; try the files in the helper's own container.
  local C="${HOME}/Library/Containers/dev.runfree.vz/Data"
  if [ -d "${C}" ]; then
    rm -rf "${C}/rfs"
    mkdir -p "${C}/rfs"
    cp -R "${B}/parts" "${C}/rfs/parts"
    cp -c "${B}/blank.ext4" "${C}/rfs/blank.ext4"
    PARTS_FOR_VARIANT="${C}/rfs/parts"
    DISK_FOR_VARIANT="${C}/rfs/blank.ext4"
    if converter_boot strict "${C}/rfs/vm"; then
      note INFO M0-files "strict sandbox boots only with every file inside its container ${C} (copied there by this script)"
    fi
    PARTS_FOR_VARIANT="${B}/parts"
    DISK_FOR_VARIANT="${B}/blank.ext4"
    # The copies (about 110 MB) live outside the work folder: remove them.
    rm -rf "${C}/rfs"
  else
    note INFO M0-files "no App Sandbox container at ${C} after the strict probe; strict boot skipped"
  fi
  # strict with files outside the container (expected to fail: the finding is how).
  converter_boot strict "${W}/vms/strict-outside" || note INFO M0-files "strict sandbox cannot use parts or sockets outside its container (see the FAIL line above)"

  # The best working variant for the rest.
  local best=""
  for v in files plain; do grep -q "^PASS M0-boot ${v}:" <<<"${summary}" && { best="${v}"; break; }; done
  [ -n "${best}" ] || { print_summary; exit 1; }
  note INFO M0-boot "using variant ${best} for the share, disk, stop and launchd checks"

  # Proxy-like disks: rw root, then a read-only second disk with a serial.
  local vm="${W}/vms/disks"
  mkdir -p "${vm}"
  cp -c "${B}/blank.ext4" "${vm}/root.ext4" && note PASS M0-clone "APFS clone (cp -c) of the blank disk as a per-session copy" || note FAIL M0-clone "cp -c failed"
  cp -c "${B}/blank.ext4" "${vm}/oauth.ext4"
  boot_vm "${best}" "${vm}" converter-initrd.cpio.gz --disk rw - "${vm}/root.ext4" --disk ro rf-oauth "${vm}/oauth.ext4"
  if wait_init_line "${vm}/console" 60 >/dev/null; then attach_checks "${best} proxy-like" "${vm}" --kind proxy-like; else note FAIL M0-disk "two-disk guest did not lock"; fi
  stop_vm "${best} two disks"

  # Agent with a share: one tag, a rw and a ro folder, a host file owned by this user.
  vm="${W}/vms/agent"
  mkdir -p "${vm}" "${W}/vms/share/work" "${W}/vms/share/policy"
  printf 'host\n' > "${W}/vms/share/work/host-file"
  cp -c "${B}/blank.ext4" "${vm}/root.ext4"
  boot_vm "${best}" "${vm}" agent-initrd.cpio.gz --disk rw - "${vm}/root.ext4" \
    --share rf work rw "${W}/vms/share/work" --share rf policy ro "${W}/vms/share/policy"
  if wait_init_line "${vm}/console" 60 >/dev/null; then
    attach_checks "${best} agent" "${vm}" --kind agent --share rf:work:policy
    note INFO M0-share "host view (uid:gid name), host user is $(id -u):$(id -g): $(cd "${W}/vms/share/work" && stat -f '%u:%g %N' host-file guest-1000 guest-root 2>&1 | tr '\n' ' ')"
  else
    note FAIL M0-boot "agent guest did not lock: $(tr '\n' ' ' < "${vm}/stderr" | cut -c1-200)"
  fi
  stop_vm "${best} agent"

  # The arm64 proxy image (VM-PX-11, D2): read-only, no root disk, `rf.role=proxy`.
  vm="${W}/vms/proxy"
  BOOT_EXTRA=" rf.role=proxy" boot_vm "${best}" "${vm}" agent-initrd.cpio.gz --disk ro - "${PARTS_FOR_VARIANT}/proxy.squashfs"
  if wait_init_line "${vm}/console" 60 >/dev/null; then
    ATTACH_ITEM=M1-proxy attach_checks "${best} proxy" "${vm}" --kind proxy --expect-build "$(cat "${B}/proxy-build")"
  else
    note FAIL M1-proxy "proxy VM did not lock: $(tr '\n' ' ' < "${vm}/stderr" | cut -c1-200)"
  fi
  stop_vm "${best} proxy"

  # SIGKILL of the launcher must not leave the VM running.
  vm="${W}/vms/kill"
  mkdir -p "${vm}"
  cp -c "${B}/blank.ext4" "${vm}/root.ext4"
  boot_vm "${best}" "${vm}" converter-initrd.cpio.gz --disk rw - "${vm}/root.ext4"
  wait_init_line "${vm}/console" 60 >/dev/null || true
  kill -KILL "${VM_PID}" 2>/dev/null || true
  wait "${VM_PID}" 2>/dev/null || true
  sleep 5
  after="$(vm_processes)"
  if [ "${after}" -le "${before}" ]; then note PASS M0-stop "SIGKILL of rf-vz leaves no Virtualization VM process (${before} before, ${after} after)"; else note FAIL M0-stop "a Virtualization VM process outlived rf-vz: ${before} before, ${after} after"; fi

  # launchd: the helper started by launchd in this user's session.
  vm="${W}/vms/launchd"
  mkdir -p "${vm}"
  chmod 0700 "${vm}"
  cp -c "${B}/blank.ext4" "${vm}/root.ext4"
  # rf-vz follows its parent and exits when that is launchd (pid 1), so a
  # wrapper shell (no exec) stands in for projectd, the parent in M1.
  launchctl submit -l dev.runfree.spike.vz -o "${vm}/stdout" -e "${vm}/stderr" -- /bin/sh -c '"$@"; :' rf-vz "${W}/bin/${best}/rf-vz" boot \
    --kernel "${B}/parts/Image" --initrd "${B}/parts/converter-initrd.cpio.gz" --cmdline "${cmdline}" --cpus 1 --memory-mib 512 \
    --port rf.ctl "${vm}/ctl" --port rf.net "${vm}/net" --disk rw - "${vm}/root.ext4" --console-log "${vm}/console" \
    && { if wait_init_line "${vm}/console" 60 >/dev/null; then note PASS M0-launchd "rf-vz under launchd (launchctl submit, user session) boots to LOCKED"; else note FAIL M0-launchd "rf-vz under launchd did not lock: $(tr '\n' ' ' < "${vm}/stderr" | cut -c1-200)"; fi; } \
    || note FAIL M0-launchd "launchctl submit failed"
  launchctl remove dev.runfree.spike.vz 2>/dev/null || true

  # The lock helper: rf-vz lock, the release build (release_check made it).
  lock_checks "${W}/bin/release/rf-vz"

  # sun_path budget for this user (spec VM-PD-1a): the longest VM socket path.
  local state="${XDG_STATE_HOME:-${HOME}/.local/state}" longest
  longest="${state}/runfree/projects/0123456789ab/vm/s-4096-abcdef/ctl"
  if [ "${#longest}" -le 103 ]; then note PASS M0-sunpath "worst-case socket path is ${#longest} bytes (limit 103): ${longest}"; else note FAIL M0-sunpath "worst-case socket path is ${#longest} bytes, over 103: ${longest}"; fi

  clone_checks "${W}/bin/plain/rf-vz" "${W}"

  print_summary
}

clone_cleanup() {
  # Detaches the M1-clone ExFAT image if it is still attached (EXIT trap).
  if [ -n "${CLONE_MNT:-}" ] && mount | grep -qF " on ${CLONE_MNT} "; then
    hdiutil detach "${CLONE_MNT}" -quiet 2>/dev/null || hdiutil detach "${CLONE_MNT}" -force -quiet 2>/dev/null || true
  fi
  CLONE_MNT=""
}

clone_checks() {
  # clone_checks <rf-vz> <work folder>: the M1-clone item. Small on purpose:
  # a 64 MiB sparse image with 16 MiB of data, a 32 MiB ExFAT image; all of it
  # under <work folder>/clone, removed at the end (also on failure).
  local vz="$1" d="$2/clone" img before after drop sum0 sum1 err
  mkdir -m 0700 "${d}" || { note FAIL M1-clone "cannot make ${d}"; return 0; }
  CLONE_MNT=""
  trap clone_cleanup EXIT
  img="${d}/img"
  mkfile -n 64m "${img}"
  dd if=/dev/urandom of="${img}" bs=1048576 count=16 conv=notrunc 2>/dev/null
  sync
  note INFO M1-clone "work folder volume: $(diskutil info "$(df "${d}" | awk 'NR==2 {print $1}')" 2>/dev/null | sed -n 's/^ *File System Personality: *//p')"
  sum0="$(shasum -a 256 "${img}" | cut -d' ' -f1)"
  before="$(df -k "${d}" | awk 'NR==2 {print $4}')"
  if "${vz}" clone "${img}" "${d}/disk-0.img" 2> "${d}/clone.err"; then
    sync
    after="$(df -k "${d}" | awk 'NR==2 {print $4}')"
    drop=$((before - after))
    if [ "${drop}" -lt 8192 ]; then
      note PASS M1-clone "rf-vz clone of a 64 MiB image holding 16 MiB of data: free space dropped ${drop} KiB (a full copy needs 16384)"
    else
      note FAIL M1-clone "free space dropped ${drop} KiB after rf-vz clone (a clone should cost far less than 16384; other disk activity can also cause this)"
    fi
    chmod 0600 "${d}/disk-0.img"
    printf 'guest-wrote' | dd of="${d}/disk-0.img" bs=1 conv=notrunc 2>/dev/null
    sum1="$(shasum -a 256 "${img}" | cut -d' ' -f1)"
    if [ "${sum0}" = "${sum1}" ] && [ "$(stat -f '%Lp %l' "${d}/disk-0.img")" = "600 1" ]; then
      note PASS M1-clone "the clone is 0600 with one link; writing to it leaves the image unchanged"
    else
      note FAIL M1-clone "image changed after a write to its clone, or the clone is not 0600 with one link ($(stat -f '%Lp %l' "${d}/disk-0.img"))"
    fi
    if "${vz}" clone "${img}" "${d}/disk-0.img" 2> "${d}/clone.err"; then
      note FAIL M1-clone "rf-vz clone replaced an existing target"
    elif grep -q '^rf-vz clone: EEXIST ' "${d}/clone.err"; then
      note PASS M1-clone "an existing target is refused: $(head -n 1 "${d}/clone.err")"
    else
      note FAIL M1-clone "an existing target gave $(head -n 1 "${d}/clone.err"), want EEXIST"
    fi
  else
    note FAIL M1-clone "rf-vz clone failed on this volume: $(head -n 1 "${d}/clone.err")"
  fi
  rm -f "${img}" "${d}/disk-0.img"

  # A volume that is not APFS: a small ExFAT disk image, attached inside the work folder only.
  mkdir -m 0700 "${d}/exfat"
  if hdiutil create -size 32m -fs ExFAT -volname RFCLONE "${d}/exfat.dmg" -quiet \
    && CLONE_MNT="${d}/exfat" && hdiutil attach "${d}/exfat.dmg" -nobrowse -noautoopen -mountpoint "${CLONE_MNT}" -quiet; then
    dd if=/dev/urandom of="${CLONE_MNT}/one" bs=1048576 count=1 2>/dev/null
    if "${vz}" clone "${CLONE_MNT}/one" "${CLONE_MNT}/two" 2> "${d}/clone.err"; then
      note FAIL M1-clone "rf-vz clone succeeded on ExFAT; it must refuse there"
    elif grep -q '^rf-vz clone: ENOTSUP ' "${d}/clone.err"; then
      note PASS M1-clone "ExFAT volume refused: $(head -n 1 "${d}/clone.err")"
    else
      note FAIL M1-clone "ExFAT volume gave $(head -n 1 "${d}/clone.err"); the host side maps only ENOTSUP and EXDEV to the APFS refusal"
    fi
    if [ -e "${CLONE_MNT}/two" ]; then note FAIL M1-clone "a file was left at the refused target on ExFAT"; fi
  else
    note FAIL M1-clone "could not create or attach the ExFAT test image"
  fi
  clone_cleanup
  trap - EXIT
  rm -rf "${d}"
}

clone_only() {
  [ "$(uname -s)" = Darwin ] || die "clone is for the Mac"
  [ "$(uname -m)" = arm64 ] || die "Apple Silicon only"
  for command in swiftc codesign plutil pnpm shasum hdiutil mkfile diskutil lsof; do
    command -v "${command}" >/dev/null 2>&1 || die "missing ${command}; see the prerequisites at the top of this script"
  done
  W="$(mktemp -d /tmp/rfs.XXXXXX)"
  W="$(cd "${W}" && pwd -P)"
  note INFO M1-clone "repo $(git -C "${repo}" rev-parse --short HEAD); work ${W}"
  sign_variant plain "${repo}/packages/vm-runtime/macos/rf-vz/rf-vz.entitlements" || { print_summary; exit 1; }
  clone_checks "${W}/bin/plain/rf-vz" "${W}"
  release_check
  lock_checks "${W}/bin/release/rf-vz"
  if (cd "${repo}" && RUNFREE_TEST_RF_VZ="${W}/bin/release/rf-vz" pnpm exec vitest run packages/cli/src/vm/projectd/lock.test.ts -t "this Mac: the real rf-vz lock") > "${W}/vitest-lock.log" 2>&1 \
    && grep -Eq 'Tests +2 passed' "${W}/vitest-lock.log"; then
    note PASS M1-lock "unit tests with the real rf-vz lock: $(grep -E 'Tests ' "${W}/vitest-lock.log" | tr -s ' ')"
  else
    note FAIL M1-lock "unit tests with the real rf-vz lock: $(grep -E 'Tests |×|Error' "${W}/vitest-lock.log" | head -n 3 | tr -s ' ' | tr '\n' ' ')"
  fi
  if (cd "${repo}" && RUNFREE_TEST_RF_VZ="${W}/bin/plain/rf-vz" pnpm exec vitest run packages/cli/src/vm/vz-launcher.test.ts -t "a real APFS clone") > "${W}/vitest-clone.log" 2>&1 \
    && grep -Eq 'Tests +1 passed' "${W}/vitest-clone.log"; then
    note PASS M1-clone "unit test with the real rf-vz: $(grep -E 'Tests ' "${W}/vitest-clone.log" | tr -s ' ')"
  else
    note FAIL M1-clone "unit test with the real rf-vz: $(grep -E 'Tests |×|Error' "${W}/vitest-clone.log" | head -n 3 | tr -s ' ' | tr '\n' ' ')"
  fi
  print_summary
}

vm_suite() {
  # vm_suite <bundle.tgz> <sha256>: the macOS VM suite (make test-runtime-vm-mac)
  # against this bundle's parts, completed here with the release rf-vz.
  local tgz="${1:?usage: mac-spike.sh vm-suite <bundle.tgz> <sha256 the bundle step printed>}"
  local want="${2:?usage: mac-spike.sh vm-suite <bundle.tgz> <sha256 the bundle step printed>}"
  [ "$(uname -s)" = Darwin ] || die "vm-suite is for the Mac"
  [ "$(uname -m)" = arm64 ] || die "Apple Silicon only"
  for command in swiftc codesign plutil pnpm shasum; do
    command -v "${command}" >/dev/null 2>&1 || die "missing ${command}; see the prerequisites at the top of this script"
  done
  [ "$(shasum -a 256 "${tgz}" | cut -d' ' -f1)" = "${want}" ] || die "${tgz} does not have the SHA-256 the bundle step printed"
  W="$(mktemp -d /tmp/rfs.XXXXXX)"
  W="$(cd "${W}" && pwd -P)"
  note INFO M1-vm "repo $(git -C "${repo}" rev-parse --short HEAD); work ${W}"
  tar -C "${W}" -xzf "${tgz}"
  local B="${W}/mac-spike"
  (cd "${B}" && shasum -a 256 -c BUNDLE.SHA256SUMS >/dev/null && cd parts && shasum -a 256 -c SHA256SUMS >/dev/null) \
    || die "the bundle does not match its SHA256SUMS"
  [ -f "${B}/agent-test.ext4.gz" ] || die "this bundle has no agent test image: rebuild it with scripts/mac-spike.sh bundle"
  gunzip "${B}/agent-test.ext4.gz"
  [ -f "${B}/runfree.gz" ] || die "this bundle has no runfree binary: rebuild it with scripts/mac-spike.sh bundle"
  gunzip "${B}/runfree.gz"
  chmod 0755 "${B}/runfree"
  # Ad hoc, with Runfree's identifier, as a local build is signed (no keychain, no network).
  local runfree_version
  if ! "${repo}/scripts/macos-code-signing.sh" sign-local "${B}/runfree" > "${W}/sign.log" 2>&1; then
    note FAIL M1-vm "signing the runfree binary failed: $(tail -n 3 "${W}/sign.log" | tr '\n' ' ')"
    print_summary
    exit 1
  elif runfree_version="$("${B}/runfree" version 2>&1)"; then
    note PASS M1-vm "runfree (darwin-arm64, release settings) signed ad hoc, starts: $(printf '%s' "${runfree_version}" | head -n 1)"
  else
    note FAIL M1-vm "the signed runfree binary does not start: $(printf '%s' "${runfree_version}" | head -n 3 | tr '\n' ' ')"
    print_summary
    exit 1
  fi
  # The parts folder layout runfree reads: <dir>/libexec/runfree/<version>/.
  local parts="${W}/vm-parts/libexec/runfree/${version}"
  mkdir -p "$(dirname "${parts}")"
  cp -c -R "${B}/parts" "${parts}"
  if (cd "${repo}" && pnpm exec tsx scripts/vm-parts-darwin-host.ts add-helpers "${parts}" "${version}") > "${W}/add-helpers.log" 2>&1; then
    note PASS M1-vm "release rf-vz built and added; the folder is a complete darwin-arm64 parts folder"
  else
    note FAIL M1-vm "add-helpers failed: $(tail -n 3 "${W}/add-helpers.log" | tr '\n' ' ')"
    print_summary
    exit 1
  fi
  # The proxy files compare the proxy VM's `hello` with the label this bundle's build recorded.
  if (cd "${repo}" && RUNFREE_VM_PARTS_DIR="${parts}" RUNFREE_VM_TEST_IMAGE="${B}/agent-test.ext4" RUNFREE_VM_PROXY_BUILD="$(cat "${B}/proxy-build")" RUNFREE_VM_MAC_RUNFREE="${B}/runfree" make test-runtime-vm-mac) > "${W}/vitest-vm.log" 2>&1; then
    note PASS M1-vm "make test-runtime-vm-mac: $(grep -E 'Test Files |Tests ' "${W}/vitest-vm.log" | tail -n 2 | tr -s ' ' | tr '\n' ' ')"
  else
    note FAIL M1-vm "make test-runtime-vm-mac: $(grep -E 'Test Files |Tests ' "${W}/vitest-vm.log" | tail -n 2 | tr -s ' ' | tr '\n' ' ')"
    # One line per failed test (the file and the test name), so the summary names what failed.
    while IFS= read -r line; do note FAIL M1-vm "${line}"; done < <(grep -E '^ *(×|FAIL) ' "${W}/vitest-vm.log" | tr -s ' ' | head -n 20)
  fi
  # No helper outlives the suite: every rf-vz it started (from a fixture root, /private/tmp/rfvm-mac-*) is gone.
  if pgrep -f "/rfvm-mac-" >/dev/null 2>&1; then
    note FAIL M1-vm "a process of the suite is still running: $(pgrep -lf "/rfvm-mac-" | tr '\n' ' ')"
  fi
  # The parts copy and the image (about 200 MB); the logs stay.
  rm -rf "${W}/vm-parts" "${B}"
  print_summary
}

print_summary() {
  local passed failed
  passed="$(printf '%s' "${summary}" | grep -c '^PASS' || true)"
  failed="$(printf '%s' "${summary}" | grep -c '^FAIL' || true)"
  {
    printf '==== runfree mac spike summary (paste this back) ====\n'
    printf '%s' "${summary}"
    printf '==== %s PASS, %s FAIL; logs in %s ====\n' "${passed}" "${failed}" "${W}"
  } | tee "${W}/summary.txt"
}

case "${1:-}" in
  bundle) bundle ;;
  run)
    shift
    run "$@"
    ;;
  clone) clone_only ;;
  vm-suite)
    shift
    vm_suite "$@"
    ;;
  *)
    printf 'usage: %s bundle | run <bundle.tgz> <sha256> | clone | vm-suite <bundle.tgz> <sha256>\n' "$0" >&2
    exit 2
    ;;
esac
