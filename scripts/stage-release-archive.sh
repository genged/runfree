#!/usr/bin/env bash
set -euo pipefail

# Defines what a release archive contains, in one place.
#
# Two scripts build the tarball: scripts/package-homebrew-artifacts.sh produces
# the unsigned candidate, and scripts/sign-adhoc-macos-target.sh re-packs it
# after codesigning. If each kept its own file list they could drift, and the
# published archive would not match the one the candidate tests ran against.
#
# Layout. Until the VM cutover (VM runtime spec D33) every archive is the
# single-file layout releases have always used:
#   runfree                       the binary
#   LICENSE, NOTICE               redistribution files
# From the cutover on (vm_release_layout=1 below; spec VM-AST-2, D22):
#   bin/runfree                   the binary
#   LICENSE, NOTICE               redistribution files
#   libexec/runfree/<version>/    VM parts, linux-x64 only, with SHA256SUMS
# runfree finds its parts from its own real path: <prefix>/bin/runfree ->
# <prefix>/libexec/runfree/<version>/. The parts manifest compiled into the
# binary is generated from the same folder (scripts/vm-parts-manifest.ts).
#
# Redistribution: a compiled Runfree binary carries third-party code, so the
# license and notice files ship inside the archive rather than only in the
# repository.

usage() {
  printf '%s\n' \
    'usage: scripts/stage-release-archive.sh <members [<target> <version>] | binary-member | has-vm-parts <target> | check-vm-parts <folder> | stage <build-dir> [<target> <version>] | pack <build-dir> <target> <version> <archive>>' \
    '' \
    '  members [<target> <version>] print the archive member names, one per line' \
    '  binary-member                print the archive path of the runfree binary' \
    '  has-vm-parts <target>        exit 0 when the target ships VM parts' \
    '  check-vm-parts <folder>      refuse unless the folder holds exactly what its SHA256SUMS lists' \
    '  stage <build-dir> <target> <version>' \
    '                               copy the redistribution files, and on a VM target the parts' \
    '                               from RUNFREE_VM_PARTS_DIR, next to the built bin/runfree' \
    '  pack <build-dir> <target> <version> <archive>' \
    '                               write the .tar.gz of the members; a VM target gets a' \
    '                               deterministic archive (needs GNU tar)'
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The cutover switch (spec D33): 0 until the VM cutover release, then 1.
# At 0 every archive keeps today's single-file layout and no target carries
# VM parts; CI still builds and checks the parts, then discards them.
# RUNFREE_VM_RELEASE_LAYOUT exists for the tests of the 1 layout only; the
# release workflow never sets it (scripts/release-workflow.test.ts).
vm_release_layout="${RUNFREE_VM_RELEASE_LAYOUT:-0}"
case "${vm_release_layout}" in
  0 | 1) ;;
  *) printf 'stage-release-archive: RUNFREE_VM_RELEASE_LAYOUT must be 0 or 1\n' >&2; exit 2 ;;
esac

# Targets that ship VM parts once the switch is on (D22). darwin-arm64 waits
# for phase M; linux-arm64 ships none (VM-SEL-4).
vm_parts_targets=(
  "linux-x64"
)

# Members that are copied in from the repository rather than built.
staged_members=(
  "LICENSE"
  "NOTICE"
)

die() {
  printf 'stage-release-archive: %s\n' "$*" >&2
  exit 1
}

has_vm_parts() {
  local target
  [ "${vm_release_layout}" = 1 ] || return 1
  for target in "${vm_parts_targets[@]}"; do
    [ "${target}" = "$1" ] && return 0
  done
  return 1
}

checksum() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  else
    sha256sum "$1" | awk '{ print $1 }'
  fi
}

# The folder must hold exactly what its SHA256SUMS lists: no link, no special
# file, no unlisted file, no missing file, no changed byte.
check_vm_parts() {
  local folder="$1" sums listed actual line hash name
  sums="${folder}/SHA256SUMS"
  [ -d "${folder}" ] && [ ! -L "${folder}" ] || die "missing VM parts folder: ${folder}"
  [ -f "${sums}" ] && [ ! -L "${sums}" ] || die "VM parts folder has no SHA256SUMS: ${folder}"
  if [ -n "$(find "${folder}" ! -type f ! -type d -print | head -n 1)" ]; then
    die "VM parts folder holds a link or special file: ${folder}"
  fi
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in
      *[!0-9a-zA-Z._+/\ -]* | /* | */ | *//* | *..* ) die "malformed SHA256SUMS line: ${line}" ;;
    esac
    hash="${line%%  *}"
    name="${line#*  }"
    case "${hash}" in
      *[!0-9a-f]* | "") die "malformed SHA256SUMS line: ${line}" ;;
    esac
    [ "${#hash}" -eq 64 ] && [ "${hash}  ${name}" = "${line}" ] || die "malformed SHA256SUMS line: ${line}"
    [ -f "${folder}/${name}" ] || die "VM part listed in SHA256SUMS is missing: ${name}"
    [ "$(checksum "${folder}/${name}")" = "${hash}" ] || die "VM part does not match SHA256SUMS: ${name}"
  done < "${sums}"
  listed="$(awk '{ print $2 }' "${sums}" | LC_ALL=C sort)"
  actual="$(cd "${folder}" && find . -type f ! -path ./SHA256SUMS -print | sed 's|^\./||' | LC_ALL=C sort)"
  [ "${listed}" = "${actual}" ] || die "VM parts folder does not match its SHA256SUMS (unlisted or duplicated files): ${folder}"
}

binary_member() {
  if [ "${vm_release_layout}" = 1 ]; then
    printf '%s\n' "bin/runfree"
  else
    printf '%s\n' "runfree"
  fi
}

print_members() {
  # The binary first: the installer and the candidate acceptance step
  # extract it by name.
  printf '%s\n' "$(binary_member)" "${staged_members[@]}"
  if [ -n "${1:-}" ] && has_vm_parts "$1"; then
    printf '%s\n' "libexec/runfree/$2"
  fi
}

# Review F7: the archive around the parts is deterministic too, so its bytes
# depend only on the member bytes and their modes: names sorted, times,
# owners and pax atime/ctime fixed, no name or time in the gzip header.
# GNU tar only (the linux-x64 release runner); bsdtar refuses the flags.
pack_deterministic() {
  local build_dir="$1" archive="$2"
  shift 2
  if ! tar -C "${build_dir}" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --mode=u+rw,go-w --format=posix --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    -cf - "$@" | gzip -9 -n > "${archive}"; then
    rm -f "${archive}"
    die "packing ${archive} failed (a VM target needs GNU tar)"
  fi
}

case "${1:-}" in
  members)
    # Target and version name the parts folder; only the 1 layout needs them.
    target="${2:-}"
    version="${3:-}"
    if [ "${vm_release_layout}" = 1 ] && { [ -z "${target}" ] || [ -z "${version}" ]; }; then
      usage >&2
      exit 2
    fi
    print_members "${target}" "${version}"
    ;;
  binary-member)
    binary_member
    ;;
  pack)
    build_dir="${2:-}"
    target="${3:-}"
    version="${4:-}"
    archive="${5:-}"
    if [ -z "${build_dir}" ] || [ -z "${target}" ] || [ -z "${version}" ] || [ -z "${archive}" ]; then
      usage >&2
      exit 2
    fi
    members=()
    while IFS= read -r member; do
      members+=("${member}")
    done < <(print_members "${target}" "${version}")
    if has_vm_parts "${target}"; then
      pack_deterministic "${build_dir}" "${archive}" "${members[@]}"
    else
      tar -C "${build_dir}" -czf "${archive}" "${members[@]}"
    fi
    ;;
  has-vm-parts)
    [ -n "${2:-}" ] || { usage >&2; exit 2; }
    has_vm_parts "$2"
    ;;
  check-vm-parts)
    [ -n "${2:-}" ] || { usage >&2; exit 2; }
    check_vm_parts "$2"
    ;;
  stage)
    build_dir="${2:-}"
    target="${3:-}"
    version="${4:-}"
    if [ -z "${build_dir}" ] || { [ "${vm_release_layout}" = 1 ] && { [ -z "${target}" ] || [ -z "${version}" ]; }; }; then
      usage >&2
      exit 2
    fi
    if [ ! -d "${build_dir}" ]; then
      printf 'missing build directory: %s\n' "${build_dir}" >&2
      exit 1
    fi
    for member in "${staged_members[@]}"; do
      source_path="${repo_root}/${member}"
      if [ ! -f "${source_path}" ]; then
        printf 'missing redistribution file: %s\n' "${source_path}" >&2
        exit 1
      fi
      cp "${source_path}" "${build_dir}/${member}"
    done
    if has_vm_parts "${target}"; then
      parts="${RUNFREE_VM_PARTS_DIR:-}"
      [ -n "${parts}" ] || die "${target} ships VM parts: set RUNFREE_VM_PARTS_DIR to the folder \`make vm-parts\` built"
      check_vm_parts "${parts}"
      dest="${build_dir}/libexec/runfree/${version}"
      rm -rf "${dest}"
      mkdir -p "$(dirname "${dest}")"
      cp -R "${parts}" "${dest}"
      chmod -R u+rwX,go+rX,go-w "${build_dir}/libexec"
      check_vm_parts "${dest}"
    fi
    ;;
  -h|--help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
