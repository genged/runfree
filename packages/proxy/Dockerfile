# syntax=docker/dockerfile:1.7
#
# Credential-injection proxy for the extracted Runfree runtime.
#
# The proxy is one `bun build --compile` binary (spec D25): the build stage
# vendors the locked dependencies, then compiles with the network off. The
# runtime stage carries that binary and no npm or node_modules. Its Node is
# only for the host CLI's sealed `node -e` root scripts and the host relay.

ARG RUNFREE_BUN_IMAGE
ARG RUNFREE_PROXY_BASE_IMAGE

FROM ${RUNFREE_BUN_IMAGE} AS proxy-build

WORKDIR /build

COPY package.json bun.lock ./
# --omit optional keeps mockttp's optional native tls-impersonate addon (only
# loaded for mirrorTlsFingerprint, which the proxy never enables) out of the
# trust-boundary binary. --ignore-scripts: no dependency code runs at install.
RUN bun install --frozen-lockfile --production --omit optional --ignore-scripts

COPY *.js ./
COPY firewall ./firewall
COPY contracts ./contracts

# Bun embeds the output basename (`/$bunfs/root/runfree-proxy`), so both
# compiles use the same one; the second proves the build is byte-stable.
# `source-map` is escodegen's optional dependency, required only when asked
# for a source map, which nothing in the proxy does; with optional packages
# omitted it stays an unresolved runtime require, as it was under `npm ci`.
RUN --network=none set -eu \
 && mkdir -p /out /check \
 && bun build --compile --external source-map main.js --outfile /out/runfree-proxy \
 && bun build --compile --external source-map main.js --outfile /check/runfree-proxy \
 && cmp /out/runfree-proxy /check/runfree-proxy \
 && rm -rf /check \
 && bun build host-relay.js --target=node --outfile /out/host-relay.js

FROM ${RUNFREE_PROXY_BASE_IMAGE}

ARG RUNFREE_APT_SOURCE_UBUNTU_URL
ARG RUNFREE_APT_SOURCE_UBUNTU_SUITES
ARG RUNFREE_APT_SOURCE_UBUNTU_COMPONENTS
ARG RUNFREE_APT_SOURCE_UBUNTU_SECURITY_URL
ARG RUNFREE_APT_SOURCE_UBUNTU_SECURITY_SUITES
ARG RUNFREE_APT_SOURCE_UBUNTU_SECURITY_COMPONENTS
ARG RUNFREE_APT_SNAPSHOT
ARG RUNFREE_APT_SIGNED_BY
ARG RUNFREE_APT_PACKAGE_CA_CERTIFICATES
ARG RUNFREE_APT_PACKAGE_DUMB_INIT
ARG RUNFREE_APT_PACKAGE_IPROUTE2
ARG RUNFREE_APT_PACKAGE_NFTABLES
ARG RUNFREE_APT_PACKAGE_BIND9_DNSUTILS
ARG RUNFREE_APT_PACKAGE_BASH
ARG RUNFREE_APT_PACKAGE_UTIL_LINUX
ARG RUNFREE_APT_PACKAGE_NODEJS

ENV DEBIAN_FRONTEND=noninteractive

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
      "$RUNFREE_APT_PACKAGE_DUMB_INIT" \
      "$RUNFREE_APT_PACKAGE_IPROUTE2" \
      "$RUNFREE_APT_PACKAGE_NFTABLES" \
      "$RUNFREE_APT_PACKAGE_BIND9_DNSUTILS" \
      "$RUNFREE_APT_PACKAGE_BASH" \
      "$RUNFREE_APT_PACKAGE_UTIL_LINUX" \
      "$RUNFREE_APT_PACKAGE_NODEJS"; do \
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
      "dumb-init=${RUNFREE_APT_PACKAGE_DUMB_INIT}" \
      "iproute2=${RUNFREE_APT_PACKAGE_IPROUTE2}" \
      "nftables=${RUNFREE_APT_PACKAGE_NFTABLES}" \
      "bind9-dnsutils=${RUNFREE_APT_PACKAGE_BIND9_DNSUTILS}" \
      "bash=${RUNFREE_APT_PACKAGE_BASH}" \
      "util-linux=${RUNFREE_APT_PACKAGE_UTIL_LINUX}" \
      "nodejs=${RUNFREE_APT_PACKAGE_NODEJS}" \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1001 --system runfree-proxy \
 && useradd --uid 1001 --gid runfree-proxy --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin runfree-proxy

WORKDIR /app/proxy

# Root-owned and 0755: the uid-1001 server can run its own binary but never
# replace it. The host relay is one bundled ES module run by the image's Node
# (package.json gives it `"type": "module"`).
COPY --from=proxy-build --chown=0:0 --chmod=0755 /out/runfree-proxy /app/proxy/runfree-proxy
COPY --from=proxy-build --chown=0:0 --chmod=0644 /out/host-relay.js /app/proxy/host-relay.js
COPY --chown=0:0 --chmod=0644 package.json /app/proxy/package.json

RUN mkdir -p /ca/private /ca/public \
 && chown -R runfree-proxy:runfree-proxy /ca

ENV PROXY_SECRET_DIR=/run/runfree-proxy-secrets \
    CA_CERT=/ca/public/proxy-ca.crt \
    CA_KEY=/ca/private/proxy-ca.key

EXPOSE 8080

ENTRYPOINT ["dumb-init", "--"]
CMD ["/app/proxy/runfree-proxy", "entrypoint"]
