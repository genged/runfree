#!/usr/bin/env bash
set -euo pipefail

# The installer for the VM cutover release (VM runtime spec D33): it installs
# bin/runfree and, on linux-x64, the VM parts folder. It is not published and
# no release uses it until the cutover, when it replaces scripts/install.sh in
# the same change that turns on vm_release_layout in
# scripts/stage-release-archive.sh. Until then scripts/install.sh stays as is.

# Run this with bash, not sh. It uses bash arrays, so `curl ... | sh` fails on a
# dash /bin/sh even though the shebang says bash: piping a script into an
# interpreter ignores its shebang. The documented command is `| bash`.
usage() {
  cat <<'EOF'
Usage: scripts/install.sh [--help]

Environment:
  RUNFREE_REPO         GitHub repository to install from. Default: genged/runfree
  RUNFREE_VERSION      Release version without or with leading v, or latest. Default: latest
  RUNFREE_INSTALL_DIR  Directory for the runfree binary. Default: $HOME/.local/bin

The installer downloads the matching release archive and checksum manifest,
verifies the archive checksum, and checks every archive member before it
writes anything. It installs the runfree binary with mode 0755 and, when the
archive carries VM parts (linux-x64), the folder libexec/runfree/<version>
next to the install directory's parent, after checking each part against the
archive's SHA256SUMS. It never accepts or processes service credentials.
EOF
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage
  exit 0
fi

if [ "$#" -gt 0 ]; then
  printf 'unknown argument: %s\n\n' "$1" >&2
  usage >&2
  exit 2
fi

# Folders this script creates are not world-writable: runfree refuses VM
# parts under a world-writable folder (VM-AST-4). It accepts group-writable
# ones, but this script does not create them.
umask 022

repo="${RUNFREE_REPO:-genged/runfree}"
version="${RUNFREE_VERSION:-latest}"
install_dir="${RUNFREE_INSTALL_DIR:-${HOME}/.local/bin}"

die() {
  printf 'runfree installer: %s\n' "$*" >&2
  exit 1
}

need_command() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

need_command curl
need_command tar
need_command install

if command -v shasum >/dev/null 2>&1; then
  checksum_command=(shasum -a 256)
elif command -v sha256sum >/dev/null 2>&1; then
  checksum_command=(sha256sum)
else
  die "missing required command: shasum or sha256sum"
fi

# This script is fetched standalone, so it cannot read
# scripts/release-targets.txt the way the packaging scripts do. The mapping
# below must stay equal to that list; scripts/install-script.test.ts asserts it,
# so an installer that offers a target the release does not build fails in CI
# rather than at a user's shell.
os_name="$(uname -s)"
arch_name="$(uname -m)"
case "${os_name}:${arch_name}" in
  Darwin:arm64) target="darwin-arm64" ;;
  Darwin:x86_64) die "Intel macOS release binaries are not published; Runfree 0.5.0 supports Apple Silicon macOS only. Build from source to run on Intel." ;;
  Linux:x86_64) target="linux-x64" ;;
  Linux:aarch64) target="linux-arm64" ;;
  Linux:arm64) target="linux-arm64" ;;
  *) die "unsupported OS/architecture: ${os_name} ${arch_name}" ;;
esac

# Bun links the Linux binaries against glibc, so they do not start on a musl
# distribution such as Alpine. Refuse before downloading. `ldd --version` names
# musl on musl systems and exits nonzero there, so capture it rather than pipe it.
if [ "${os_name}" = "Linux" ]; then
  ldd_version="$(ldd --version 2>&1 || true)"
  case "${ldd_version}" in
    *musl*) die "Linux release binaries need glibc; musl systems such as Alpine are not supported. Build from source on a glibc system." ;;
  esac
fi

if [ "${version}" = "latest" ]; then
  latest_json="$(mktemp)"
  curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" -o "${latest_json}"
  tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${latest_json}" | head -n 1)"
  rm -f "${latest_json}"
  [ -n "${tag}" ] || die "could not resolve latest release tag for ${repo}"
  version="${tag#v}"
else
  version="${version#v}"
fi

[ -n "${version}" ] || die "empty release version"
# The version names the parts folder; only a plain release version may.
case "${version}" in
  *[!0-9A-Za-z.-]* | .* | *..*) die "invalid release version: ${version}" ;;
esac

archive_name="runfree-${version}-${target}.tar.gz"
manifest_name="runfree-${version}.sha256"
base_url="https://github.com/${repo}/releases/download/v${version}"
archive_url="${base_url}/${archive_name}"
manifest_url="${base_url}/${manifest_name}"

tmp_dir="$(mktemp -d)"
parts_tmp=""
parts_old=""
cleanup() {
  rm -rf "${tmp_dir}"
  # An interrupted parts swap leaves no half folder behind.
  [ -z "${parts_tmp}" ] || rm -rf "${parts_tmp}"
  [ -z "${parts_old}" ] || rm -rf "${parts_old}"
}
trap cleanup EXIT

archive_path="${tmp_dir}/${archive_name}"
manifest_path="${tmp_dir}/${manifest_name}"
extract_dir="${tmp_dir}/extract"

curl -fsSL "${archive_url}" -o "${archive_path}"
curl -fsSL "${manifest_url}" -o "${manifest_path}"

expected_hash=""
while read -r hash file _rest; do
  case "${file}" in
    "${archive_name}" | */"${archive_name}")
      expected_hash="${hash}"
      break
      ;;
  esac
done < "${manifest_path}"

[ -n "${expected_hash}" ] || die "${manifest_name} does not contain ${archive_name}"

actual_hash="$("${checksum_command[@]}" "${archive_path}" | awk '{ print $1 }')"
if [ "${actual_hash}" != "${expected_hash}" ]; then
  die "checksum mismatch for ${archive_name}: expected ${expected_hash}, got ${actual_hash}"
fi

# Every member is checked before anything is extracted or installed: only the
# names this release layout uses, only regular files and folders. Releases up
# to 0.7.0 hold a single top-level `runfree`; later ones hold `bin/runfree`
# and, on linux-x64, the VM parts folder `libexec/runfree/<version>/` (VM
# runtime spec VM-AST-2, D22).
vm_parts_target="linux-x64"
parts_member="libexec/runfree/${version}"
member_list="${tmp_dir}/members"
member_types="${tmp_dir}/member-types"
tar -tzf "${archive_path}" > "${member_list}" || die "cannot list ${archive_name}"
tar -tvzf "${archive_path}" > "${member_types}" || die "cannot list ${archive_name}"

layout=""
has_parts=0
while IFS= read -r member; do
  case "${member}" in
    /* | ../* | */../* | */.. | ..) die "archive member escapes the install folder: ${member}" ;;
  esac
  case "${member}" in
    runfree) [ "${layout}" = "bin" ] && die "archive holds both runfree and bin/runfree"; layout="legacy" ;;
    bin/runfree) [ "${layout}" = "legacy" ] && die "archive holds both runfree and bin/runfree"; layout="bin" ;;
    bin/ | LICENSE | NOTICE | libexec/ | libexec/runfree/) ;;
    "${parts_member}" | "${parts_member}/") has_parts=1 ;;
    "${parts_member}/"*) has_parts=1 ;;
    *) die "unexpected archive member: ${member}" ;;
  esac
done < "${member_list}"
while IFS= read -r line; do
  case "${line}" in
    -* | d*) ;;
    *) die "archive holds a link or special file: ${line}" ;;
  esac
  case "${line}" in
    *" -> "* | *" link to "*) die "archive holds a link: ${line}" ;;
  esac
done < "${member_types}"

[ -n "${layout}" ] || die "archive did not contain runfree binary"
if [ "${layout}" = "bin" ] && [ "${target}" = "${vm_parts_target}" ] && [ "${has_parts}" -ne 1 ]; then
  die "archive ${archive_name} has no VM parts folder ${parts_member}; refusing a partial install"
fi

mkdir -p "${extract_dir}"
tar -xzf "${archive_path}" -C "${extract_dir}"
if [ -n "$(find "${extract_dir}" ! -type f ! -type d -print | head -n 1)" ]; then
  die "archive extracted a link or special file"
fi
if [ "${layout}" = "legacy" ]; then
  binary_path="${extract_dir}/runfree"
else
  binary_path="${extract_dir}/bin/runfree"
fi
[ -f "${binary_path}" ] || die "archive did not contain runfree binary"

file_sha256() {
  "${checksum_command[@]}" "$1" | awk '{ print $1 }'
}

# The parts folder must hold exactly what its SHA256SUMS lists (the binary
# checks the same hashes, compiled into it, before each use).
if [ "${has_parts}" -eq 1 ]; then
  parts_dir="${extract_dir}/${parts_member}"
  sums="${parts_dir}/SHA256SUMS"
  [ -f "${sums}" ] || die "VM parts folder has no SHA256SUMS"
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in
      *[!0-9a-zA-Z._+/\ -]* | */ | *//* | *..*) die "malformed SHA256SUMS line: ${line}" ;;
    esac
    hash="${line%%  *}"
    name="${line#*  }"
    case "${hash}" in
      *[!0-9a-f]* | "") die "malformed SHA256SUMS line: ${line}" ;;
    esac
    case "${name}" in
      /* | "") die "malformed SHA256SUMS line: ${line}" ;;
    esac
    [ "${#hash}" -eq 64 ] && [ "${hash}  ${name}" = "${line}" ] || die "malformed SHA256SUMS line: ${line}"
    [ -f "${parts_dir}/${name}" ] || die "VM part listed in SHA256SUMS is missing: ${name}"
    [ "$(file_sha256 "${parts_dir}/${name}")" = "${hash}" ] || die "VM part does not match SHA256SUMS: ${name}"
  done < "${sums}"
  listed="$(awk '{ print $2 }' "${sums}" | LC_ALL=C sort)"
  actual="$(cd "${parts_dir}" && find . -type f ! -path ./SHA256SUMS -print | sed 's|^\./||' | LC_ALL=C sort)"
  [ "${listed}" = "${actual}" ] || die "VM parts folder does not match its SHA256SUMS"
fi

install -d -m 0755 "${install_dir}"

# runfree finds its parts from its own real path: <prefix>/bin/runfree ->
# <prefix>/libexec/runfree/<version>. It refuses a folder (or a parent up to
# the prefix) that is world-writable or owned by a user other than this one or
# root (group-writable is accepted, VM-AST-4), so check that here too before
# writing into it.
if [ "${has_parts}" -eq 1 ]; then
  install_dir_real="$(cd "${install_dir}" && pwd -P)" || die "cannot resolve ${install_dir}"
  prefix="$(dirname "${install_dir_real}")"
  uid="$(id -u)"
  for dir in "${prefix}" "${prefix}/libexec" "${prefix}/libexec/runfree"; do
    [ -e "${dir}" ] || continue
    [ -d "${dir}" ] && [ ! -L "${dir}" ] || die "${dir} is not a folder"
    if [ -n "$(find "${dir}" -maxdepth 0 -perm -002 -print)" ]; then
      die "${dir} is world-writable; runfree would refuse its VM parts there"
    fi
    if [ -z "$(find "${dir}" -maxdepth 0 \( -user "${uid}" -o -user 0 \) -print)" ]; then
      die "${dir} is owned by another user; runfree would refuse its VM parts there"
    fi
  done
  # Create only what is missing: an existing folder keeps its own mode.
  for dir in "${prefix}/libexec" "${prefix}/libexec/runfree"; do
    [ -d "${dir}" ] || install -d -m 0755 "${dir}"
  done
  parts_dest="${prefix}/${parts_member}"
  parts_tmp="${prefix}/libexec/runfree/.${version}.tmp.$$"
  parts_old="${prefix}/libexec/runfree/.${version}.old.$$"
  rm -rf "${parts_tmp}" "${parts_old}"
  cp -R "${extract_dir}/${parts_member}" "${parts_tmp}"
  chmod -R u+rwX,go+rX,go-w "${parts_tmp}"
  # Reinstalling the same version is the reclaim for a damaged parts folder:
  # the new folder replaces the old one whole.
  if [ -e "${parts_dest}" ]; then
    mv "${parts_dest}" "${parts_old}"
  fi
  mv "${parts_tmp}" "${parts_dest}"
  rm -rf "${parts_old}"
  printf 'installed VM parts to %s\n' "${parts_dest}"
fi

# The binary last, so it is never in place without the parts it names.
install -m 0755 "${binary_path}" "${install_dir}/runfree"

printf 'installed runfree to %s\n' "${install_dir}/runfree"
case ":${PATH:-}:" in
  *:"${install_dir}":*) ;;
  *) printf 'warning: %s is not on PATH\n' "${install_dir}" >&2 ;;
esac
