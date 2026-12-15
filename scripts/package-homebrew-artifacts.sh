#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

all_targets=()
while IFS= read -r known_target; do
  [ -n "${known_target}" ] || continue
  all_targets+=("${known_target}")
done < <("${script_dir}/release-targets.sh" list)

if [ "$#" -gt 0 ]; then
  targets=("$@")
elif [ -n "${RUNFREE_ARTIFACT_TARGETS:-}" ]; then
  read -r -a targets <<< "${RUNFREE_ARTIFACT_TARGETS}"
else
  targets=("${all_targets[@]}")
fi

if [ "${#targets[@]}" -eq 0 ]; then
  printf 'no release targets selected\n' >&2
  exit 1
fi

is_known_target() {
  local candidate="$1"
  local target
  for target in "${all_targets[@]}"; do
    if [ "${candidate}" = "${target}" ]; then
      return 0
    fi
  done
  return 1
}

for target in "${targets[@]}"; do
  if ! is_known_target "${target}"; then
    printf 'unknown release target: %s\n' "${target}" >&2
    exit 1
  fi
done

for command in node tar; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    printf 'missing required command: %s\n' "${command}" >&2
    exit 1
  fi
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(
  node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version)' \
    "${repo_root}/package.json"
)"
out_dir="${RUNFREE_ARTIFACT_DIR:-${repo_root}/dist/homebrew}"

mkdir -p "${out_dir}"
# The bun compile below runs from a scratch working directory, so every path
# derived from this one has to be absolute: a relative --outfile would land in
# that scratch directory and the archive step would then miss its binary.
out_dir="$(cd "${out_dir}" && pwd)"

shopt -s nullglob
for stale_archive in "${out_dir}/runfree-${version}-"*.tar.gz; do
  stale_name="$(basename "${stale_archive}")"
  keep=0
  for target in "${targets[@]}"; do
    if [ "${stale_name}" = "runfree-${version}-${target}.tar.gz" ]; then
      keep=1
      break
    fi
  done
  if [ "${keep}" -ne 1 ]; then
    rm -f "${stale_archive}" "${stale_archive}.sha256"
  fi
done
shopt -u nullglob
rm -f "${out_dir}/runfree-${version}.sha256"

# A target with VM parts needs the folder `make vm-parts` built (D22). Check
# it before anything is built, so a missing or drifted folder costs nothing.
for target in "${targets[@]}"; do
  if "${script_dir}/stage-release-archive.sh" has-vm-parts "${target}"; then
    [ -n "${RUNFREE_VM_PARTS_DIR:-}" ] || {
      printf '%s ships VM parts: set RUNFREE_VM_PARTS_DIR to the folder `make vm-parts` built\n' "${target}" >&2
      exit 1
    }
    "${script_dir}/stage-release-archive.sh" check-vm-parts "${RUNFREE_VM_PARTS_DIR}"
    # The proxy binary inside the parts' proxy image (OLD-2): the parts build
    # writes it to proxy-build beside libexec/. Without it no running proxy
    # counts as this build's, so every policy change would refuse.
    [[ "${RUNFREE_VM_PROXY_BUILD:-}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
      printf '%s ships VM parts: set RUNFREE_VM_PROXY_BUILD to the sha256:<hex> label in proxy-build beside the parts build'"'"'s libexec/\n' "${target}" >&2
      exit 1
    }
  fi
done

pnpm --dir "${repo_root}" build:runtime
pnpm --dir "${repo_root}" generate:assets

# Each binary compiles in the parts manifest of its own target (VM-AST-3).
# The generated module is put back afterwards, so packaging leaves the tree
# as it found it.
manifest_module="${repo_root}/packages/cli/src/vm/parts-manifest.generated.ts"
manifest_backup="$(mktemp)"
cp "${manifest_module}" "${manifest_backup}"
restore_manifest_module() {
  cp "${manifest_backup}" "${manifest_module}"
  rm -f "${manifest_backup}"
}
trap restore_manifest_module EXIT

for target in "${targets[@]}"; do
  build_dir="${out_dir}/build/${target}"
  binary="${build_dir}/$("${script_dir}/stage-release-archive.sh" binary-member)"
  archive="${out_dir}/runfree-${version}-${target}.tar.gz"

  rm -rf "${build_dir}"
  mkdir -p "$(dirname "${binary}")"

  if "${script_dir}/stage-release-archive.sh" has-vm-parts "${target}"; then
    pnpm --dir "${repo_root}" exec tsx scripts/vm-parts-manifest.ts module "${RUNFREE_VM_PARTS_DIR}" "${version}" "${target}" --proxy-build "${RUNFREE_VM_PROXY_BUILD}"
  else
    pnpm --dir "${repo_root}" exec tsx scripts/vm-parts-manifest.ts module-empty
  fi

  bun_cwd="$(mktemp -d)"
  if ! (
    cd "${bun_cwd}"
    # bunw runs the Bun in .bun-version and refuses any other.
    # The same flags as scripts/bun-compile-flags.ts. A release build also
    # turns the developer switches off (RUNFREE_BACKEND and the like
    # refuse; packages/cli/src/dev-switches.ts, VM runtime spec VM-SEL-1).
    "${repo_root}/bunw" build "${repo_root}/packages/cli/src/cli.ts" \
      --compile --bytecode --format=esm \
      --define RUNFREE_DEV_SWITCHES=false \
      --target "bun-${target}" \
      --outfile "${binary}"
  ); then
    rm -rf "${bun_cwd}"
    exit 1
  fi
  rm -rf "${bun_cwd}"

  "${script_dir}/stage-release-archive.sh" stage "${build_dir}" "${target}" "${version}"
  "${script_dir}/stage-release-archive.sh" pack "${build_dir}" "${target}" "${version}" "${archive}"
  printf 'built %s\n' "${target}"
done

if [ "${RUNFREE_SKIP_CHECKSUM:-}" != "1" ]; then
  RUNFREE_ARTIFACT_DIR="${out_dir}" "${repo_root}/scripts/checksum-release-artifacts.sh" "${version}"
fi

printf 'wrote Homebrew artifacts to %s\n' "${out_dir}"
