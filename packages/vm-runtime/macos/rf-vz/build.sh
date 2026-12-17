#!/usr/bin/env bash
set -euo pipefail

# Builds and ad-hoc signs rf-vz, Runfree's Virtualization.framework launcher
# (VM runtime plan phase M, M0; spec D39, D40). Runs on an Apple Silicon Mac
# with the Xcode Command Line Tools; never on a user's machine (D22) and never
# in the Linux gates.
#
#   build.sh <out-dir> [<entitlements-plist>]
#
# RF_VZ_SPIKE=1 makes a spike build: it compiles with -D RF_VZ_SPIKE, which
# adds the `probe` mode (Probe.swift, review S10). Any other value, or none,
# makes the release build, which has no probe code at all.
#
# One `swiftc` call (no Package.swift: no dependency, nothing to resolve),
# the Info.plist embedded (a bundle identifier for the signature and for the
# spike's sandboxed variants), then
# `codesign --sign -` (ad-hoc, D40: Developer ID and notarization are
# decided before release) with the hardened runtime and the entitlements.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build.sh <out-dir> [<entitlements-plist>]}"
entitlements="${2:-${here}/rf-vz.entitlements}"
identifier="dev.runfree.vz"

[ "$(uname -s)" = Darwin ] || { echo "build.sh: macOS only" >&2; exit 2; }
[ "$(uname -m)" = arm64 ] || { echo "build.sh: Apple Silicon only" >&2; exit 2; }
for command in swiftc codesign plutil; do
  command -v "${command}" >/dev/null 2>&1 || { echo "build.sh: missing ${command} (install the Xcode Command Line Tools: xcode-select --install)" >&2; exit 2; }
done
plutil -lint "${entitlements}" >/dev/null
plutil -lint "${here}/Info.plist" >/dev/null

spike=()
case "${RF_VZ_SPIKE:-}" in
  1) spike=(-D RF_VZ_SPIKE) ;;
  "" | 0) ;;
  *) echo "build.sh: RF_VZ_SPIKE must be 1, 0 or unset" >&2; exit 2 ;;
esac

mkdir -p "${out}"
swiftc -O -swift-version 5 -target arm64-apple-macos13.0 \
  ${spike[@]+"${spike[@]}"} \
  -framework Virtualization \
  -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "${here}/Info.plist" \
  -o "${out}/rf-vz" "${here}"/Sources/*.swift
codesign --force --sign - --identifier "${identifier}" --options runtime --entitlements "${entitlements}" "${out}/rf-vz"
codesign --verify --strict "${out}/rf-vz"
echo "built ${out}/rf-vz ($([ "${#spike[@]}" -gt 0 ] && echo "spike build, with probe" || echo "release build, no probe"); ad-hoc signed, identifier ${identifier}); entitlements:"
codesign --display --entitlements - --xml "${out}/rf-vz" 2>/dev/null | plutil -p - || codesign --display --entitlements - "${out}/rf-vz"
