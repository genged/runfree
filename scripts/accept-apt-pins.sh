#!/usr/bin/env bash
set -euo pipefail

# Copies a proposed Ubuntu pin update into this checkout, and prints a Markdown
# list of the changed versions. Used by .github/workflows/update-apt-pins.yml.
#
#   scripts/accept-apt-pins.sh <directory with the two proposed files>
#
# The job that computes the update runs npm packages, so its files are
# untrusted input to the job that can write to the repository. This script is
# the check between them: only apt.snapshot and apt.packages may differ from
# this checkout, the snapshot only moves forward, and no version moves back.
# It must not run anything from node_modules. It cannot prove the generated
# file; the required Verify check regenerates it and fails on any difference.
#
# Needs jq and dpkg (both on GitHub's Ubuntu runners).

export LC_ALL=C

die() {
  printf 'accept-apt-pins: %s\n' "$*" >&2
  exit 1
}

[ "$#" -eq 1 ] || die 'usage: accept-apt-pins.sh <directory>'
incoming="$1"
lock_name=runtime-inputs.lock.json
assets_name=embedded-assets.generated.ts
lock_path="packages/agent-runtime/${lock_name}"
assets_path="packages/cli/src/${assets_name}"
max_bytes=4194304

[ "$(find "${incoming}" -mindepth 1 | wc -l)" -eq 2 ] || die 'expected exactly two files'
for name in "${lock_name}" "${assets_name}"; do
  file="${incoming}/${name}"
  { [ -f "${file}" ] && [ ! -L "${file}" ]; } || die "${name} is missing or not a regular file"
  [ "$(wc -c < "${file}")" -le "${max_bytes}" ] || die "${name} is too large"
done
new="${incoming}/${lock_name}"

# One canonical spelling: no duplicate keys or odd formatting for a reader to miss.
jq --indent 2 . "${new}" | cmp -s - "${new}" || die 'the lock is not canonical JSON'

rest='del(.apt.snapshot, .apt.packages)'
[ "$(jq -cS "${rest}" "${new}")" = "$(jq -cS "${rest}" "${lock_path}")" ] || die 'the lock changes more than the apt snapshot and versions'
[ "$(jq -c '.apt.packages | keys' "${new}")" = "$(jq -c '.apt.packages | keys' "${lock_path}")" ] || die 'the lock changes the package list'
jq -e '[.apt.snapshot, .apt.packages[]] | all(type == "string")' "${new}" >/dev/null || die 'a version is not a string'

old_snapshot="$(jq -r .apt.snapshot "${lock_path}")"
new_snapshot="$(jq -r .apt.snapshot "${new}")"
[[ "${new_snapshot}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die 'the snapshot is malformed'
[[ "${new_snapshot}" > "${old_snapshot}" ]] || die 'the snapshot does not move forward'
[[ ! "${new_snapshot}" > "$(date -u +%Y%m%dT%H%M%SZ)" ]] || die 'the snapshot is in the future'

changes=''
while IFS= read -r name; do
  old="$(jq -r --arg name "${name}" '.apt.packages[$name]' "${lock_path}")"
  version="$(jq -r --arg name "${name}" '.apt.packages[$name]' "${new}")"
  [[ "${version}" =~ ^[0-9][A-Za-z0-9.+:~-]*$ ]] || die "the version of ${name} is malformed"
  dpkg --compare-versions "${version}" ge "${old}" || die "${name} moves back"
  [ "${version}" = "${old}" ] || changes+="- \`${name}\`: \`${old}\` -> \`${version}\`"$'\n'
done < <(jq -r '.apt.packages | keys[]' "${lock_path}")

cat "${new}" > "${lock_path}"
cat "${incoming}/${assets_name}" > "${assets_path}"

printf 'Ubuntu snapshot: `%s` -> `%s`\n\n' "${old_snapshot}" "${new_snapshot}"
printf '%s' "${changes:-No pinned version changed. Their dependencies and the base image packages may have.
}"
