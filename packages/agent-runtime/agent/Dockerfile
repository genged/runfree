# syntax=docker/dockerfile:1.7
#
# Agent agent image for the extracted Runfree runtime.

ARG RUNFREE_UV_IMAGE
ARG RUNFREE_AGENT_BASE_IMAGE

FROM ${RUNFREE_UV_IMAGE} AS uv
FROM ${RUNFREE_AGENT_BASE_IMAGE}

ARG RUNFREE_APT_SOURCE_UBUNTU_URL
ARG RUNFREE_APT_SOURCE_UBUNTU_SUITES
ARG RUNFREE_APT_SOURCE_UBUNTU_COMPONENTS
ARG RUNFREE_APT_SOURCE_UBUNTU_SECURITY_URL
ARG RUNFREE_APT_SOURCE_UBUNTU_SECURITY_SUITES
ARG RUNFREE_APT_SOURCE_UBUNTU_SECURITY_COMPONENTS
ARG RUNFREE_APT_SNAPSHOT
ARG RUNFREE_APT_SIGNED_BY
ARG RUNFREE_APT_PACKAGE_CA_CERTIFICATES
ARG RUNFREE_APT_PACKAGE_CURL
ARG RUNFREE_APT_PACKAGE_SUDO
ARG RUNFREE_APT_PACKAGE_GIT
ARG RUNFREE_APT_PACKAGE_JQ
ARG RUNFREE_APT_PACKAGE_RIPGREP
ARG RUNFREE_APT_PACKAGE_ZSH
ARG RUNFREE_APT_PACKAGE_IPROUTE2
ARG RUNFREE_APT_PACKAGE_NETCAT_OPENBSD
ARG RUNFREE_APT_PACKAGE_BIND9_DNSUTILS
ARG RUNFREE_APT_PACKAGE_NODEJS
ARG RUNFREE_APT_PACKAGE_NPM
ARG RUNFREE_GH_VERSION
ARG RUNFREE_GH_LINUX_AMD64_DEB_URL
ARG RUNFREE_GH_LINUX_AMD64_DEB_SHA256
ARG RUNFREE_GH_LINUX_ARM64_DEB_URL
ARG RUNFREE_GH_LINUX_ARM64_DEB_SHA256
ARG RUNFREE_AGY_VERSION
ARG RUNFREE_AGY_LINUX_AMD64_TARBALL_URL
ARG RUNFREE_AGY_LINUX_AMD64_TARBALL_SHA512
ARG RUNFREE_AGY_LINUX_ARM64_TARBALL_URL
ARG RUNFREE_AGY_LINUX_ARM64_TARBALL_SHA512
ARG RUNFREE_PNPM_VERSION

COPY --from=uv /uv /uvx /usr/local/bin/

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN set -eu \
 && for value in \
      "$RUNFREE_APT_SOURCE_UBUNTU_URL" \
      "$RUNFREE_APT_SOURCE_UBUNTU_SUITES" \
      "$RUNFREE_APT_SOURCE_UBUNTU_COMPONENTS" \
      "$RUNFREE_APT_SOURCE_UBUNTU_SECURITY_URL" \
      "$RUNFREE_APT_SOURCE_UBUNTU_SECURITY_SUITES" \
      "$RUNFREE_APT_SOURCE_UBUNTU_SECURITY_COMPONENTS" \
      "$RUNFREE_APT_SNAPSHOT" \
      "$RUNFREE_APT_SIGNED_BY" \
      "$RUNFREE_APT_PACKAGE_CA_CERTIFICATES" \
      "$RUNFREE_APT_PACKAGE_CURL" \
      "$RUNFREE_APT_PACKAGE_SUDO" \
      "$RUNFREE_APT_PACKAGE_GIT" \
      "$RUNFREE_APT_PACKAGE_JQ" \
      "$RUNFREE_APT_PACKAGE_RIPGREP" \
      "$RUNFREE_APT_PACKAGE_ZSH" \
      "$RUNFREE_APT_PACKAGE_IPROUTE2" \
      "$RUNFREE_APT_PACKAGE_NETCAT_OPENBSD" \
      "$RUNFREE_APT_PACKAGE_BIND9_DNSUTILS" \
      "$RUNFREE_APT_PACKAGE_NODEJS" \
      "$RUNFREE_APT_PACKAGE_NPM" \
      "$RUNFREE_GH_VERSION" \
      "$RUNFREE_GH_LINUX_AMD64_DEB_URL" \
      "$RUNFREE_GH_LINUX_AMD64_DEB_SHA256" \
      "$RUNFREE_GH_LINUX_ARM64_DEB_URL" \
      "$RUNFREE_GH_LINUX_ARM64_DEB_SHA256" \
      "$RUNFREE_AGY_VERSION" \
      "$RUNFREE_AGY_LINUX_AMD64_TARBALL_URL" \
      "$RUNFREE_AGY_LINUX_AMD64_TARBALL_SHA512" \
      "$RUNFREE_AGY_LINUX_ARM64_TARBALL_URL" \
      "$RUNFREE_AGY_LINUX_ARM64_TARBALL_SHA512" \
      "$RUNFREE_PNPM_VERSION"; do \
        test -n "$value"; \
    done

# Installs from a dated snapshot of the Ubuntu archive, because the live archive
# drops a pinned version as soon as an update replaces it. The snapshot server
# redirects to HTTPS and the base image has no CA certificates yet, so this one
# step skips TLS checks for that host. Integrity is apt's check of the Ubuntu
# archive signature, as it is for the plain-HTTP archives. The options are per
# command: the finished image keeps the live archives and normal TLS checks.
# The upgrade brings the base image's own packages to the same snapshot.
RUN set -eu \
 && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources \
 && test -f "$RUNFREE_APT_SIGNED_BY" \
 && { \
      printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: %s\nSigned-By: %s\n\n' \
        "$RUNFREE_APT_SOURCE_UBUNTU_URL" \
        "$RUNFREE_APT_SOURCE_UBUNTU_SUITES" \
        "$RUNFREE_APT_SOURCE_UBUNTU_COMPONENTS" \
        "$RUNFREE_APT_SIGNED_BY"; \
      printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: %s\nSigned-By: %s\n' \
        "$RUNFREE_APT_SOURCE_UBUNTU_SECURITY_URL" \
        "$RUNFREE_APT_SOURCE_UBUNTU_SECURITY_SUITES" \
        "$RUNFREE_APT_SOURCE_UBUNTU_SECURITY_COMPONENTS" \
        "$RUNFREE_APT_SIGNED_BY"; \
    } > /etc/apt/sources.list.d/runfree.sources \
 && printf 'Acquire::Retries "3";\n' > /etc/apt/apt.conf.d/99runfree-apt \
 && snapshot=( \
      --snapshot "$RUNFREE_APT_SNAPSHOT" \
      -o Acquire::https::snapshot.ubuntu.com::Verify-Peer=false \
      -o Acquire::https::snapshot.ubuntu.com::Verify-Host=false \
    ) \
 && apt-get update "${snapshot[@]}" \
 && apt-get upgrade -y --with-new-pkgs --no-install-recommends "${snapshot[@]}" \
 && apt-get install -y --no-install-recommends "${snapshot[@]}" \
      "ca-certificates=${RUNFREE_APT_PACKAGE_CA_CERTIFICATES}" \
      "curl=${RUNFREE_APT_PACKAGE_CURL}" \
      "sudo=${RUNFREE_APT_PACKAGE_SUDO}" \
      "git=${RUNFREE_APT_PACKAGE_GIT}" \
      "jq=${RUNFREE_APT_PACKAGE_JQ}" \
      "ripgrep=${RUNFREE_APT_PACKAGE_RIPGREP}" \
      "zsh=${RUNFREE_APT_PACKAGE_ZSH}" \
      "iproute2=${RUNFREE_APT_PACKAGE_IPROUTE2}" \
      "netcat-openbsd=${RUNFREE_APT_PACKAGE_NETCAT_OPENBSD}" \
      "bind9-dnsutils=${RUNFREE_APT_PACKAGE_BIND9_DNSUTILS}" \
      "nodejs=${RUNFREE_APT_PACKAGE_NODEJS}" \
      "npm=${RUNFREE_APT_PACKAGE_NPM}" \
 && git_version="${RUNFREE_APT_PACKAGE_GIT#*:}" \
 && git_version="${git_version%%-*}" \
 && git --version | grep -F "git version ${git_version}" >/dev/null \
 && tmp_git_probe="$(mktemp -d)" \
 && git -C "$tmp_git_probe" init -q \
 && if git -C "$tmp_git_probe" worktree repair -h > /tmp/git-worktree-help.txt 2>&1; then help_status=0; else help_status="$?"; fi \
 && case "$help_status" in 0|129) ;; *) exit "$help_status" ;; esac \
 && grep -F "relative-paths" /tmp/git-worktree-help.txt >/dev/null \
 && rm -f /tmp/git-worktree-help.txt \
 && rm -rf "$tmp_git_probe" \
 && rm -rf /var/lib/apt/lists/*

RUN set -eu \
 && arch="$(dpkg --print-architecture)" \
 && case "$arch" in \
      amd64) gh_url="$RUNFREE_GH_LINUX_AMD64_DEB_URL"; gh_sha="$RUNFREE_GH_LINUX_AMD64_DEB_SHA256" ;; \
      arm64) gh_url="$RUNFREE_GH_LINUX_ARM64_DEB_URL"; gh_sha="$RUNFREE_GH_LINUX_ARM64_DEB_SHA256" ;; \
      *) echo "unsupported GitHub CLI architecture: $arch" >&2; exit 1 ;; \
    esac \
 && curl -fsSLo /tmp/gh.deb "$gh_url" \
 && printf '%s  /tmp/gh.deb\n' "$gh_sha" | sha256sum -c - \
 && apt-get update --snapshot "$RUNFREE_APT_SNAPSHOT" \
 && apt-get install -y --no-install-recommends --snapshot "$RUNFREE_APT_SNAPSHOT" /tmp/gh.deb \
 && rm -f /tmp/gh.deb \
 && rm -rf /var/lib/apt/lists/* \
 && gh --version | grep -F "gh version $RUNFREE_GH_VERSION" >/dev/null

# Antigravity CLI: a single prebuilt binary. The sha512 pin is the integrity
# boundary; Google's install script is not used because it cannot pin a
# version. Its self-updater is disabled by the agent env (AGY_CLI_DISABLE_AUTO_UPDATE).
RUN set -eu \
 && arch="$(dpkg --print-architecture)" \
 && case "$arch" in \
      amd64) agy_url="$RUNFREE_AGY_LINUX_AMD64_TARBALL_URL"; agy_sha="$RUNFREE_AGY_LINUX_AMD64_TARBALL_SHA512" ;; \
      arm64) agy_url="$RUNFREE_AGY_LINUX_ARM64_TARBALL_URL"; agy_sha="$RUNFREE_AGY_LINUX_ARM64_TARBALL_SHA512" ;; \
      *) echo "unsupported Antigravity CLI architecture: $arch" >&2; exit 1 ;; \
    esac \
 && curl -fsSLo /tmp/agy.tar.gz "$agy_url" \
 && printf '%s  /tmp/agy.tar.gz\n' "$agy_sha" | sha512sum -c - \
 && install -d -m 0755 /opt/antigravity-cli \
 && tar -xzf /tmp/agy.tar.gz -C /opt/antigravity-cli --no-same-owner antigravity \
 && rm -f /tmp/agy.tar.gz \
 && chmod 0755 /opt/antigravity-cli/antigravity \
 && ln -s /opt/antigravity-cli/antigravity /usr/local/bin/agy

COPY agent-tools/package.json agent-tools/package-lock.json /opt/runfree-agent-tools/
RUN node -e 'const [major, minor] = process.versions.node.split(".").map(Number); if (major < 22 || (major === 22 && minor < 19)) { console.error("Pi requires Node >=22.19.0"); process.exit(1); }'
RUN npm ci --prefix /opt/runfree-agent-tools --omit=dev --ignore-scripts \
 && node -e 'const pkg = require("/opt/runfree-agent-tools/node_modules/pnpm/package.json"); if (pkg.version !== process.env.RUNFREE_PNPM_VERSION) { console.error(`pnpm lock mismatch: ${pkg.version} !== ${process.env.RUNFREE_PNPM_VERSION}`); process.exit(1); }' \
 && npm cache clean --force
RUN --network=none npm rebuild --prefix /opt/runfree-agent-tools --omit=dev
COPY claude-runfree.sh /usr/local/libexec/runfree/claude
COPY codex-runfree.sh /usr/local/libexec/runfree/codex
# The first process of a `runfree mcp auth` session, behind the entry below.
COPY mcp-login.sh /usr/local/libexec/runfree/mcp-login
# The session container's first process: waits for the proxy to report the
# session active, then execs the typed agent argv. Cooperation, not
# enforcement; see docs/architecture.md "Readiness Entry". When
# `RUNFREE_HOST_SERVICES` is set, the entry also starts host-service-relay in
# the background before the readiness loop; it survives the exec above to
# relay approved host services for the whole session.
COPY session-entry.sh /usr/local/libexec/runfree/session-entry
COPY session-ready-probe.cjs /usr/local/libexec/runfree/session-ready-probe
COPY host-service-relay.cjs /usr/local/libexec/runfree/host-service-relay
RUN chmod 0755 /usr/local/libexec/runfree/claude \
      /usr/local/libexec/runfree/codex \
      /usr/local/libexec/runfree/mcp-login \
      /usr/local/libexec/runfree/session-entry \
      /usr/local/libexec/runfree/session-ready-probe \
      /usr/local/libexec/runfree/host-service-relay \
 && ln -s /opt/runfree-agent-tools/node_modules/.bin/claude /usr/local/libexec/runfree/claude-real \
 && ln -s /usr/local/libexec/runfree/claude /usr/local/bin/claude \
 && ln -s /opt/runfree-agent-tools/node_modules/.bin/codex /usr/local/libexec/runfree/codex-real \
 && ln -s /usr/local/libexec/runfree/codex /usr/local/bin/codex \
 && ln -s /opt/runfree-agent-tools/node_modules/.bin/pi /usr/local/bin/pi \
 && ln -s /opt/runfree-agent-tools/node_modules/.bin/pnpm /usr/local/bin/pnpm \
 && ln -s /opt/runfree-agent-tools/node_modules/.bin/tsx /usr/local/bin/tsx

# The `runfree` skill tells the agent how network access works. It is one
# root-owned file with a link where each agent CLI looks. The per-project agent
# state mounts hide ~/.claude, ~/.codex, ~/.pi/agent, and ~/.gemini, so the
# links are in places that they do not cover: Claude Code's managed folder
# here, and ~/.agents/skills (Codex, Pi, Antigravity) below. Information only.
COPY skills/runfree/SKILL.md /usr/local/share/runfree/skills/runfree/SKILL.md
RUN chmod 0755 /usr/local/share/runfree /usr/local/share/runfree/skills /usr/local/share/runfree/skills/runfree \
 && chmod 0444 /usr/local/share/runfree/skills/runfree/SKILL.md \
 && install -d -m 0755 /etc/claude-code /etc/claude-code/.claude /etc/claude-code/.claude/skills \
 && ln -s /usr/local/share/runfree/skills/runfree /etc/claude-code/.claude/skills/runfree

ARG USERNAME=agent
ARG UID=1000
ARG GID=1000

# The agent-home block below is held equal to agentHomeMountParents() plus
# ~/.local/bin by packages/cli/src/runtime/agent-home-dirs.test.ts.
RUN set -eu \
 && existing_user="$(getent passwd "${UID}" | cut -d: -f1 || true)" \
 && if [ -n "$existing_user" ] && [ "$existing_user" != "$USERNAME" ]; then userdel -r "$existing_user" 2>/dev/null || userdel "$existing_user"; fi \
 && existing_group="$(getent group "${GID}" | cut -d: -f1 || true)" \
 && if [ -n "$existing_group" ] && [ "$existing_group" != "$USERNAME" ]; then groupmod --new-name "$USERNAME" "$existing_group"; fi \
 && if ! getent group "$USERNAME" >/dev/null; then groupadd --gid "${GID}" "$USERNAME"; fi \
 && groupmod --gid "${GID}" "$USERNAME" \
 && if getent passwd "$USERNAME" >/dev/null; then usermod --uid "${UID}" --gid "${GID}" --home "/home/${USERNAME}" --shell /usr/bin/zsh "$USERNAME"; else useradd --uid "${UID}" --gid "${GID}" --create-home --shell /usr/bin/zsh "$USERNAME"; fi \
 && mkdir -p "/home/${USERNAME}" \
 && chown "${USERNAME}:${USERNAME}" "/home/${USERNAME}" \
 && install -d -m 0755 -o "${USERNAME}" -g "${USERNAME}" \
      # runfree:agent-home-dirs:begin
      "/home/${USERNAME}/.bun" \
      "/home/${USERNAME}/.bun/install" \
      "/home/${USERNAME}/.cache" \
      "/home/${USERNAME}/.config" \
      "/home/${USERNAME}/.local" \
      "/home/${USERNAME}/.local/bin" \
      "/home/${USERNAME}/.local/share" \
      "/home/${USERNAME}/.local/share/pnpm" \
      "/home/${USERNAME}/.pi"
# runfree:agent-home-dirs:end

# The agent can add its own skills beside the link, or replace the link in its
# own home. That changes only what this one container tells itself.
RUN install -d -m 0755 -o "${USERNAME}" -g "${USERNAME}" "/home/${USERNAME}/.agents" "/home/${USERNAME}/.agents/skills" \
 && ln -s /usr/local/share/runfree/skills/runfree "/home/${USERNAME}/.agents/skills/runfree"

RUN printf 'export PATH=$PATH:/home/%s/.local/bin\nautoload -Uz compinit && compinit\n' "${USERNAME}" \
      > "/home/${USERNAME}/.zshrc" \
 && chown "${USERNAME}:${USERNAME}" "/home/${USERNAME}/.zshrc"
RUN mkdir -p /workspaces \
 && chown "${USERNAME}:${USERNAME}" /workspaces

USER ${USERNAME}
WORKDIR /workspace

CMD ["sleep", "infinity"]
