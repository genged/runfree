# VM parts build (VM runtime spec VM-AST-2, D22; plan WP1.3, review S6).
#
# Run by scripts/build-vm-parts.ts only: in the CI release job, and by
# developers through `make vm-parts`. Never on a user's machine. Every input
# is pinned in packages/agent-runtime/runtime-inputs.lock.json:
#
#   images   the official Docker Hub `rust` (Alpine, static musl) and
#            `ubuntu:24.04` images, by digest; the builder itself is the
#            official `moby/buildkit` image, by digest
#   debs     Ubuntu 24.04 archive packages by version and SHA-256; the build
#            script downloads and checks them before they enter the context
#   crates   Cargo.lock with checksums
#
# The proxy binary (`proxy/runfree-proxy` in the context) is not built here:
# build-vm-parts.ts compiles it first with the Docker proxy image's own
# build stage, the same Bun image and the same sources (D2, D25: one proxy).
#
# Only the `vendor` stage has network: it fetches the crates Cargo.lock pins
# (cargo checks each checksum). Every later RUN has `--network=none`, so no
# compile, link, extract or cpio step can fetch anything. No `# syntax=`
# line: the built-in frontend of the pinned BuildKit (`vm.images.buildkit`,
# the builder build-vm-parts.ts creates) runs `RUN --network`, and an
# unpinned frontend image would be one more input.
#
# Output (`FROM scratch AS parts`), the folder `libexec/runfree/<version>/`:
#   rfconfine                 static musl binary
#   vmlinuz                   the Ubuntu kernel, unchanged
#   agent-initrd.cpio.gz      init, busybox, virtiofs.ko, virtio-rng.ko, vsockbridge, agent-init.sh
#   converter-initrd.cpio.gz  init, busybox, vsockbridge (image converter, VM-IC-1)
#   proxy.squashfs            the proxy VM's read-only root (VM-PX-1, D32): the
#                             proxy binary, util-linux setpriv, busybox,
#                             vsockbridge and their glibc libraries; booted by
#                             the agent initramfs with `rf.role=proxy` (VM-PX-11)
#   virtiofsd/                Ubuntu virtiofsd with its own loader and libraries
#   licenses/                 the Ubuntu copyright file of each shipped package
#                             (libgcc-s1 has none of its own: its doc folder is a
#                             link to gcc-14-base, which is not an input)
# Regular files and folders only: links are copied as files.
#
# Second target, `parts-darwin-arm64` (plan phase M; spec §18, D22): the
# arm64 guest parts for the Virtualization.framework launcher, built on the
# same amd64 builder with no emulation. Inputs: `vm.darwinArm64` in the lock
# (Ubuntu ports arm64 kernel, busybox, libc6, libcap-ng0 and util-linux
# debs, and the pinned toolchain's `rust-std` for aarch64-unknown-linux-musl,
# linked by the toolchain's own `rust-lld`), the amd64 cpio, zstd,
# squashfs-tools and liblzo2 debs as build tools, and the arm64 proxy binary
# (`proxy-arm64/runfree-proxy` in the context: build-vm-parts.ts compiles it
# from the Docker proxy image's build stage with `--target=bun-linux-arm64`
# and the pinned Bun linux-aarch64 runtime, D2, D25). Output:
#   Image                     the Ubuntu arm64 kernel, gunzipped (the
#                             framework's Linux boot loader takes no
#                             compressed kernel); otherwise unchanged
#   agent-initrd.cpio.gz      the same tree as linux-x64, arm64 binaries
#   converter-initrd.cpio.gz  the same tree as linux-x64, arm64 binaries, plus
#                             mke2fs (the guest formats its own disk on macOS)
#   proxy.squashfs            the linux-x64 proxy image recipe, arm64 binaries
#   oauth-blank.ext4          the proxy VM's blank 16 MiB OAuth disk (macOS
#                             ships no mkfs.ext4), made reproducibly
#   licenses/                 the copyright file of each shipped package
# No rfconfine (App Sandbox replaces it on macOS), no virtiofsd (the
# framework serves virtiofs). The `parts` target never reads these stages,
# so the linux-x64 parts are byte-identical with or without them.

ARG RUNFREE_VM_RUST_IMAGE
ARG RUNFREE_VM_UBUNTU_IMAGE

FROM ${RUNFREE_VM_RUST_IMAGE} AS vendor
WORKDIR /src
COPY crates/ /src/
RUN cargo vendor --locked --versioned-dirs /vendor > /cargo-vendor.toml

FROM ${RUNFREE_VM_RUST_IMAGE} AS rust
WORKDIR /src
COPY crates/ /src/
COPY --from=vendor /vendor /vendor
COPY --from=vendor /cargo-vendor.toml /src/.cargo/config.toml
ENV CARGO_INCREMENTAL=0 \
    SOURCE_DATE_EPOCH=0 \
    RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/src=/build --remap-path-prefix=/vendor=/vendor --remap-path-prefix=/usr/local/cargo=/cargo"
# The target is explicit: a non-musl builder image fails here, not later.
RUN --network=none cargo build --release --locked --offline --target x86_64-unknown-linux-musl -p rfconfine -p vsockbridge \
 && mkdir -p /out \
 && for bin in rfconfine vsockbridge; do \
      out="target/x86_64-unknown-linux-musl/release/${bin}"; \
      if readelf -lW "${out}" | grep -q 'program interpreter'; then \
        echo "${bin} is not statically linked" >&2; exit 1; \
      fi; \
      install -m 0755 "${out}" "/out/${bin}"; \
    done

FROM ${RUNFREE_VM_UBUNTU_IMAGE} AS assemble
ARG RUNFREE_VM_KERNEL_RELEASE
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY debs/ /debs/
# Build tools from pinned debs (no apt, no network).
RUN --network=none set -eu \
 && test -n "${RUNFREE_VM_KERNEL_RELEASE}" \
 && dpkg-deb -x /debs/cpio.deb / \
 && dpkg-deb -x /debs/zstd.deb / \
 && dpkg-deb -x /debs/liblzo2.deb / \
 && dpkg-deb -x /debs/squashfsTools.deb / \
 && cpio --version >/dev/null \
 && zstd --version >/dev/null \
 && mksquashfs -version >/dev/null \
 && for deb in kernelImage kernelModules busybox virtiofsd libc6 libgccS1 libseccomp2 libcapNg0 utilLinux; do \
      mkdir -p "/x/${deb}" && dpkg-deb -x "/debs/${deb}.deb" "/x/${deb}"; \
    done

COPY --from=rust /out/ /rust/
COPY initramfs/ /initramfs/

# The parts folder. Modes are set here, not taken from the context.
RUN --network=none set -eu \
 && umask 022 \
 && P=/parts \
 && mkdir -p "$P/licenses" "$P/virtiofsd/lib64" "$P/virtiofsd/lib/x86_64-linux-gnu" "$P/virtiofsd/usr/libexec" \
 && install -m 0755 /rust/rfconfine "$P/rfconfine" \
 && install -m 0644 "/x/kernelImage/boot/vmlinuz-${RUNFREE_VM_KERNEL_RELEASE}" "$P/vmlinuz" \
 && L=/usr/lib/x86_64-linux-gnu \
 && install -m 0755 "/x/libc6${L}/ld-linux-x86-64.so.2" "$P/virtiofsd/lib64/ld-linux-x86-64.so.2" \
 && for deb in libc6 libgccS1 libseccomp2 libcapNg0; do \
      find "/x/${deb}${L}" -mindepth 1 -maxdepth 1 -name '*.so*' ! -name 'ld-linux-x86-64.so.2' -print0 \
        | while IFS= read -r -d '' lib; do install -m 0644 "$(readlink -f "$lib")" "$P/virtiofsd/lib/x86_64-linux-gnu/$(basename "$lib")"; done; \
    done \
 && install -m 0755 /x/virtiofsd/usr/libexec/virtiofsd "$P/virtiofsd/usr/libexec/virtiofsd" \
 && for pkg in kernelImage:linux-image busybox:busybox-static virtiofsd:virtiofsd libc6:libc6 libseccomp2:libseccomp2 libcapNg0:libcap-ng0 utilLinux:util-linux; do \
      deb="${pkg%%:*}"; name="${pkg#*:}"; \
      copyright="$(find "/x/${deb}/usr/share/doc" -name copyright -type f | LC_ALL=C sort | head -n 1)"; \
      test -n "${copyright}" || { echo "no copyright file in ${deb}" >&2; exit 1; }; \
      install -m 0644 "${copyright}" "$P/licenses/${name}.copyright"; \
    done

# The agent initramfs (VM-AG-2): sorted entries, owner 0:0, mtime 0, inode
# numbers renumbered, no device numbers, `gzip -n` (no name, no time).
RUN --network=none set -eu \
 && umask 022 \
 && T=/tree \
 && mkdir -p "$T/bin" "$T/mods" "$T/rf" \
 && install -m 0755 /x/busybox/usr/bin/busybox "$T/bin/busybox" \
 && zstd -q -d "/x/kernelModules/lib/modules/${RUNFREE_VM_KERNEL_RELEASE}/kernel/fs/fuse/virtiofs.ko.zst" -o "$T/mods/virtiofs.ko" \
 && zstd -q -d "/x/kernelModules/lib/modules/${RUNFREE_VM_KERNEL_RELEASE}/kernel/drivers/char/hw_random/virtio-rng.ko.zst" -o "$T/mods/virtio-rng.ko" \
 && chmod 0644 "$T/mods/virtiofs.ko" "$T/mods/virtio-rng.ko" \
 && install -m 0755 /rust/vsockbridge "$T/rf/vsockbridge" \
 && install -m 0755 /initramfs/agent/init "$T/init" \
 && install -m 0644 /initramfs/agent/agent-init.sh "$T/rf/agent-init.sh" \
 && chmod 0755 "$T" "$T/bin" "$T/mods" "$T/rf" \
 && find "$T" -exec touch -h -d @0 {} + \
 && (cd "$T" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort \
      | cpio -o -H newc --reproducible --owner=0:0 --quiet) \
    | gzip -9 -n > /parts/agent-initrd.cpio.gz \
 && chmod 0644 /parts/agent-initrd.cpio.gz

# The converter initramfs (VM-IC-1): the same reproducible cpio rules. No
# module: the converter has no share, and its disk and transport drivers are
# built in to the pinned kernel.
RUN --network=none set -eu \
 && umask 022 \
 && T=/conv-tree \
 && mkdir -p "$T/bin" "$T/rf" \
 && install -m 0755 /x/busybox/usr/bin/busybox "$T/bin/busybox" \
 && install -m 0755 /rust/vsockbridge "$T/rf/vsockbridge" \
 && install -m 0755 /initramfs/converter/init "$T/init" \
 && chmod 0755 "$T" "$T/bin" "$T/rf" \
 && find "$T" -exec touch -h -d @0 {} + \
 && (cd "$T" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort \
      | cpio -o -H newc --reproducible --owner=0:0 --quiet) \
    | gzip -9 -n > /parts/converter-initrd.cpio.gz \
 && chmod 0644 /parts/converter-initrd.cpio.gz

# The proxy VM image (VM-PX-1, D32): a read-only squashfs-zstd root. Only
# what the VM path runs: the proxy binary (`vm-entry` is its subcommand,
# VM-PX-3), `setpriv` (the server's privilege drop), busybox (`mount` for the
# OAuth disk), `vsockbridge`, and the glibc and libcap-ng they load. No nft,
# ip or CA bundle: the VM has no network card and no firewall (VM-PX-3,
# VM-PX-4), and the proxy checks upstream TLS with Bun's built-in roots. No
# init of its own: the agent initramfs mounts it and execs `vm-entry`
# (VM-PX-11), so /proc, /sys, /dev, /run and /tmp are empty mount points.
# The loader lists each binary's libraries from the tree alone; a missing
# one fails the build. Reproducible: owner 0:0, every time 0, no xattrs;
# mksquashfs sorts directory entries itself. The binary is bind-mounted and
# the tree removed in the same step, so neither lands in a layer.
RUN --network=none --mount=type=bind,source=proxy,target=/proxy-bin set -eu \
 && umask 022 \
 && T=/proxy-tree \
 && L=usr/lib/x86_64-linux-gnu \
 && mkdir -p "$T/app/proxy" "$T/usr/bin" "$T/usr/local/bin" "$T/usr/lib64" "$T/$L" \
      "$T/proc" "$T/sys" "$T/dev" "$T/run" "$T/tmp" \
 && ln -s usr/bin "$T/bin" && ln -s usr/bin "$T/sbin" && ln -s bin "$T/usr/sbin" \
 && ln -s usr/lib "$T/lib" && ln -s usr/lib64 "$T/lib64" \
 && install -m 0755 /proxy-bin/runfree-proxy "$T/app/proxy/runfree-proxy" \
 && install -m 0755 /x/utilLinux/usr/bin/setpriv "$T/usr/bin/setpriv" \
 && install -m 0755 /x/busybox/usr/bin/busybox "$T/usr/bin/busybox" \
 && for applet in sh mount umount ip cat ls; do ln -s busybox "$T/usr/bin/${applet}"; done \
 && install -m 0755 /rust/vsockbridge "$T/usr/local/bin/vsockbridge" \
 && install -m 0755 "/x/libc6/${L}/ld-linux-x86-64.so.2" "$T/usr/lib64/ld-linux-x86-64.so.2" \
 && for so in libc.so.6 libm.so.6 libpthread.so.0 libdl.so.2; do \
      install -m 0644 "$(readlink -f "/x/libc6/${L}/${so}")" "$T/${L}/${so}"; \
    done \
 && install -m 0644 "$(readlink -f "/x/libcapNg0/${L}/libcap-ng.so.0")" "$T/${L}/libcap-ng.so.0" \
 && for bin in app/proxy/runfree-proxy usr/bin/setpriv; do \
      libs="$("$T/usr/lib64/ld-linux-x86-64.so.2" --library-path "$T/${L}" --list "$T/${bin}")"; \
      if printf '%s\n' "${libs}" | grep -q 'not found'; then echo "${bin} needs a library the image lacks: ${libs}" >&2; exit 1; fi; \
    done \
 && find "$T" -exec touch -h -d @0 {} + \
 && mksquashfs "$T" /parts/proxy.squashfs -noappend -reproducible -mkfs-time 0 -all-time 0 -all-root \
      -no-xattrs -comp zstd -Xcompression-level 19 -quiet >/dev/null \
 && chmod 0644 /parts/proxy.squashfs \
 && rm -rf "$T"

FROM scratch AS parts
COPY --from=assemble /parts/ /

# ---------------------------------------------------------------- darwin-arm64

FROM ${RUNFREE_VM_RUST_IMAGE} AS rust-arm64
WORKDIR /src
COPY crates/ /src/
COPY --from=vendor /vendor /vendor
COPY --from=vendor /cargo-vendor.toml /src/.cargo/config.toml
COPY rust-std/ /rust-std/
ENV CARGO_INCREMENTAL=0 \
    SOURCE_DATE_EPOCH=0 \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/src=/build --remap-path-prefix=/vendor=/vendor --remap-path-prefix=/usr/local/cargo=/cargo"
# The checked rust-std tarball (build-vm-parts.ts hashed it against the lock)
# goes into the pinned toolchain's own sysroot: its target library folder
# only, nothing else from the tarball.
RUN --network=none set -eu \
 && T=aarch64-unknown-linux-musl \
 && mkdir -p /tmp/std \
 && tar -xzf /rust-std/rust-std.tar.gz -C /tmp/std \
 && src="$(find /tmp/std -mindepth 5 -maxdepth 5 -type d -path "*/lib/rustlib/${T}" | head -n 1)" \
 && test -n "${src}" \
 && cp -R "${src}" "$(rustc --print sysroot)/lib/rustlib/${T}" \
 && rm -rf /tmp/std \
 && cargo build --release --locked --offline --target "${T}" -p vsockbridge \
 && mkdir -p /out \
 && out="target/${T}/release/vsockbridge" \
 && readelf -hW "${out}" | grep -q 'Machine: *AArch64' \
 && if readelf -lW "${out}" | grep -q 'program interpreter'; then echo "vsockbridge (arm64) is not statically linked" >&2; exit 1; fi \
 && install -m 0755 "${out}" /out/vsockbridge

# The arm64 proxy image tree (see `assemble-darwin-arm64` for the squash).
# Loader at its Ubuntu arm64 path: /lib/ld-linux-aarch64.so.1 (the
# interpreter the binaries name) links to aarch64-linux-gnu/, as in libc6.
FROM ${RUNFREE_VM_UBUNTU_IMAGE} AS proxy-tree-darwin-arm64
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY debs-arm64/ /debs-arm64/
COPY --from=rust-arm64 /out/ /rust/
RUN --network=none --mount=type=bind,source=proxy-arm64,target=/proxy-bin set -eu \
 && umask 022 \
 && for deb in busybox libc6 libcapNg0 utilLinux; do \
      mkdir -p "/x/${deb}" && dpkg-deb -x "/debs-arm64/${deb}.deb" "/x/${deb}"; \
    done \
 && T=/proxy-tree \
 && L=usr/lib/aarch64-linux-gnu \
 && mkdir -p "$T/app/proxy" "$T/usr/bin" "$T/usr/local/bin" "$T/$L" \
      "$T/proc" "$T/sys" "$T/dev" "$T/run" "$T/tmp" \
 && ln -s usr/bin "$T/bin" && ln -s usr/bin "$T/sbin" && ln -s bin "$T/usr/sbin" \
 && ln -s usr/lib "$T/lib" \
 && install -m 0755 /proxy-bin/runfree-proxy "$T/app/proxy/runfree-proxy" \
 && install -m 0755 /x/utilLinux/usr/bin/setpriv "$T/usr/bin/setpriv" \
 && install -m 0755 /x/busybox/usr/bin/busybox "$T/usr/bin/busybox" \
 && for applet in sh mount umount ip cat ls; do ln -s busybox "$T/usr/bin/${applet}"; done \
 && install -m 0755 /rust/vsockbridge "$T/usr/local/bin/vsockbridge" \
 && install -m 0755 "/x/libc6/${L}/ld-linux-aarch64.so.1" "$T/${L}/ld-linux-aarch64.so.1" \
 && ln -s aarch64-linux-gnu/ld-linux-aarch64.so.1 "$T/usr/lib/ld-linux-aarch64.so.1" \
 && for so in libc.so.6 libm.so.6 libpthread.so.0 libdl.so.2; do \
      install -m 0644 "$(readlink -f "/x/libc6/${L}/${so}")" "$T/${L}/${so}"; \
    done \
 && install -m 0644 "$(readlink -f "/x/libcapNg0/${L}/libcap-ng.so.0")" "$T/${L}/libcap-ng.so.0"

FROM ${RUNFREE_VM_RUST_IMAGE} AS proxy-check-darwin-arm64
COPY --from=proxy-tree-darwin-arm64 /proxy-tree/ /proxy-tree/
RUN --network=none set -eu \
 && T=/proxy-tree \
 && L=usr/lib/aarch64-linux-gnu \
 && for f in app/proxy/runfree-proxy usr/bin/setpriv usr/bin/busybox usr/local/bin/vsockbridge $(cd "$T" && ls "$L"/*.so*); do \
      readelf -hW "$T/$f" | grep -q 'Machine: *AArch64' || { echo "$f is not an AArch64 ELF" >&2; exit 1; }; \
      interp="$(readelf -lW "$T/$f" | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')"; \
      if [ -n "$interp" ] && [ ! -e "$T$interp" ]; then echo "$f needs the loader $interp, which the image lacks" >&2; exit 1; fi; \
      for lib in $(readelf -dW "$T/$f" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p'); do \
        [ -e "$T/$L/$lib" ] || { echo "$f needs $lib, which the image lacks" >&2; exit 1; }; \
      done; \
    done \
 && [ -n "$(readelf -lW "$T/app/proxy/runfree-proxy" | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')" ]

# The darwin-arm64 converter tree: the linux-x64 recipe (init, busybox,
# vsockbridge) plus Ubuntu's mke2fs, its /etc/mke2fs.conf and the glibc
# libraries it links, because macOS has no mkfs.ext4 and the guest formats
# its own output disk (`rf.format=1`, initramfs/converter/init). mke2fs runs
# before any image byte arrives; the image's own files are never run here.
# Same loader layout as the arm64 proxy image.
FROM ${RUNFREE_VM_UBUNTU_IMAGE} AS converter-tree-darwin-arm64
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY debs-arm64/ /debs-arm64/
COPY --from=rust-arm64 /out/ /rust/
COPY initramfs/ /initramfs/
RUN --network=none set -eu \
 && umask 022 \
 && for deb in busybox libc6 e2fsprogs libext2fs2 libcomErr2 libblkid1 libuuid1; do \
      mkdir -p "/x/${deb}" && dpkg-deb -x "/debs-arm64/${deb}.deb" "/x/${deb}"; \
    done \
 && T=/conv-tree \
 && L=usr/lib/aarch64-linux-gnu \
 && mkdir -p "$T/bin" "$T/rf" "$T/sbin" "$T/etc" "$T/$L" \
 && ln -s usr/lib "$T/lib" \
 && install -m 0755 /x/busybox/usr/bin/busybox "$T/bin/busybox" \
 && install -m 0755 /rust/vsockbridge "$T/rf/vsockbridge" \
 && install -m 0755 /initramfs/converter/init "$T/init" \
 && mke2fs="$(find /x/e2fsprogs -path '*/sbin/mke2fs' -type f | head -n 1)" \
 && test -n "${mke2fs}" \
 && install -m 0755 "${mke2fs}" "$T/sbin/mke2fs" \
 && install -m 0644 /x/e2fsprogs/etc/mke2fs.conf "$T/etc/mke2fs.conf" \
 && install -m 0755 "/x/libc6/${L}/ld-linux-aarch64.so.1" "$T/${L}/ld-linux-aarch64.so.1" \
 && ln -s aarch64-linux-gnu/ld-linux-aarch64.so.1 "$T/usr/lib/ld-linux-aarch64.so.1" \
 && install -m 0644 "$(readlink -f "/x/libc6/${L}/libc.so.6")" "$T/${L}/libc.so.6" \
 && for pair in libext2fs2:libext2fs.so.2 libext2fs2:libe2p.so.2 libcomErr2:libcom_err.so.2 libblkid1:libblkid.so.1 libuuid1:libuuid.so.1; do \
      deb="${pair%%:*}"; so="${pair#*:}"; \
      install -m 0644 "$(readlink -f "/x/${deb}/${L}/${so}")" "$T/${L}/${so}"; \
    done

# The converter tree is checked like the proxy tree: every ELF is AArch64 and
# its loader and NEEDED libraries are in the tree; mke2fs is glibc-linked.
FROM ${RUNFREE_VM_RUST_IMAGE} AS converter-check-darwin-arm64
COPY --from=converter-tree-darwin-arm64 /conv-tree/ /conv-tree/
RUN --network=none set -eu \
 && T=/conv-tree \
 && L=usr/lib/aarch64-linux-gnu \
 && for f in sbin/mke2fs bin/busybox rf/vsockbridge $(cd "$T" && ls "$L"/*.so*); do \
      readelf -hW "$T/$f" | grep -q 'Machine: *AArch64' || { echo "$f is not an AArch64 ELF" >&2; exit 1; }; \
      interp="$(readelf -lW "$T/$f" | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')"; \
      if [ -n "$interp" ] && [ ! -e "$T$interp" ]; then echo "$f needs the loader $interp, which the tree lacks" >&2; exit 1; fi; \
      for lib in $(readelf -dW "$T/$f" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p'); do \
        [ -e "$T/$L/$lib" ] || { echo "$f needs $lib, which the tree lacks" >&2; exit 1; }; \
      done; \
    done \
 && [ -n "$(readelf -lW "$T/sbin/mke2fs" | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')" ]

FROM ${RUNFREE_VM_UBUNTU_IMAGE} AS assemble-darwin-arm64
ARG RUNFREE_VM_KERNEL_RELEASE
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY debs/ /debs/
COPY debs-arm64/ /debs-arm64/
# Build tools from the pinned amd64 debs; the arm64 debs are only unpacked.
RUN --network=none set -eu \
 && test -n "${RUNFREE_VM_KERNEL_RELEASE}" \
 && dpkg-deb -x /debs/cpio.deb / \
 && dpkg-deb -x /debs/zstd.deb / \
 && dpkg-deb -x /debs/liblzo2.deb / \
 && dpkg-deb -x /debs/squashfsTools.deb / \
 && cpio --version >/dev/null \
 && zstd --version >/dev/null \
 && mksquashfs -version >/dev/null \
 && for deb in kernelImage kernelModules busybox libc6 libcapNg0 utilLinux e2fsprogs libext2fs2 libcomErr2 libblkid1 libuuid1; do \
      mkdir -p "/x/${deb}" && dpkg-deb -x "/debs-arm64/${deb}.deb" "/x/${deb}"; \
    done

COPY --from=rust-arm64 /out/ /rust/
COPY initramfs/ /initramfs/

# The kernel: the Ubuntu arm64 `vmlinuz` is a gzip of the arm64 `Image`
# (with its signed EFI stub); the framework boots only the uncompressed
# Image, so it is gunzipped here and checked for the arm64 Image magic
# ("ARMd" at offset 56). The bytes are Ubuntu's, never patched (D9, D35).
RUN --network=none set -eu \
 && umask 022 \
 && P=/parts \
 && mkdir -p "$P/licenses" \
 && gzip -dc "/x/kernelImage/boot/vmlinuz-${RUNFREE_VM_KERNEL_RELEASE}" > "$P/Image" \
 && test "$(dd if="$P/Image" bs=1 skip=56 count=4 2>/dev/null)" = "ARMd" \
 && chmod 0644 "$P/Image" \
 && test "$(od -An -tx1 -j18 -N2 /x/busybox/usr/bin/busybox | tr -d ' \n')" = "b700" \
 && for pkg in kernelImage:linux-image busybox:busybox-static libc6:libc6 libcapNg0:libcap-ng0 utilLinux:util-linux e2fsprogs:e2fsprogs libext2fs2:libext2fs2t64 libcomErr2:libcom-err2 libblkid1:libblkid1 libuuid1:libuuid1; do \
      deb="${pkg%%:*}"; name="${pkg#*:}"; \
      copyright="$(find "/x/${deb}/usr/share/doc" -name copyright -type f | LC_ALL=C sort | head -n 1)"; \
      test -n "${copyright}" || { echo "no copyright file in ${deb}" >&2; exit 1; }; \
      install -m 0644 "${copyright}" "$P/licenses/${name}.copyright"; \
    done

# The agent initramfs: the linux-x64 recipe with the arm64 binaries.
RUN --network=none set -eu \
 && umask 022 \
 && T=/tree \
 && mkdir -p "$T/bin" "$T/mods" "$T/rf" \
 && install -m 0755 /x/busybox/usr/bin/busybox "$T/bin/busybox" \
 && zstd -q -d "/x/kernelModules/lib/modules/${RUNFREE_VM_KERNEL_RELEASE}/kernel/fs/fuse/virtiofs.ko.zst" -o "$T/mods/virtiofs.ko" \
 && zstd -q -d "/x/kernelModules/lib/modules/${RUNFREE_VM_KERNEL_RELEASE}/kernel/drivers/char/hw_random/virtio-rng.ko.zst" -o "$T/mods/virtio-rng.ko" \
 && chmod 0644 "$T/mods/virtiofs.ko" "$T/mods/virtio-rng.ko" \
 && install -m 0755 /rust/vsockbridge "$T/rf/vsockbridge" \
 && install -m 0755 /initramfs/agent/init "$T/init" \
 && install -m 0644 /initramfs/agent/agent-init.sh "$T/rf/agent-init.sh" \
 && chmod 0755 "$T" "$T/bin" "$T/mods" "$T/rf" \
 && find "$T" -exec touch -h -d @0 {} + \
 && (cd "$T" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort \
      | cpio -o -H newc --reproducible --owner=0:0 --quiet) \
    | gzip -9 -n > /parts/agent-initrd.cpio.gz \
 && chmod 0644 /parts/agent-initrd.cpio.gz

# The converter initramfs: the tree `converter-check-darwin-arm64` passed
# (the linux-x64 recipe with the arm64 binaries, plus mke2fs), with the same
# reproducible cpio rules.
COPY --from=converter-check-darwin-arm64 /conv-tree/ /conv-tree/
RUN --network=none set -eu \
 && T=/conv-tree \
 && chmod 0755 "$T" "$T/bin" "$T/rf" "$T/sbin" "$T/etc" \
 && find "$T" -exec touch -h -d @0 {} + \
 && (cd "$T" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort \
      | cpio -o -H newc --reproducible --owner=0:0 --quiet) \
    | gzip -9 -n > /parts/converter-initrd.cpio.gz \
 && chmod 0644 /parts/converter-initrd.cpio.gz

# The arm64 proxy VM image: the linux-x64 recipe (VM-PX-1, D32) with the
# arm64 binaries and glibc. The tree is checked before it is squashed: the
# builder cannot run the arm64 loader (`--list`, as linux-x64 does), so
# `proxy-check-darwin-arm64` reads each ELF's interpreter and NEEDED entries
# with readelf and refuses one the tree lacks, or a binary that is not
# AArch64; `assemble-darwin-arm64` squashes only the tree that stage passed.
COPY --from=proxy-check-darwin-arm64 /proxy-tree/ /proxy-tree/
RUN --network=none set -eu \
 && T=/proxy-tree \
 && find "$T" -exec touch -h -d @0 {} + \
 && mksquashfs "$T" /parts/proxy.squashfs -noappend -reproducible -mkfs-time 0 -all-time 0 -all-root \
      -no-xattrs -comp zstd -Xcompression-level 19 -quiet >/dev/null \
 && chmod 0644 /parts/proxy.squashfs \
 && rm -rf "$T"

# The proxy VM's blank OAuth disk (VM-PX-7): macOS has no mkfs.ext4, so the
# host copies these bytes into a new disk (oauth-disk.ts). The same 16 MiB
# and root_owner=0:0 the Linux host's mkfs.ext4 uses, made reproducible with
# a fixed UUID, a fixed directory hash seed and a fixed time; mke2fs is the
# pinned Ubuntu image's own e2fsprogs. No package of it ships in the part.
RUN --network=none set -eu \
 && umask 022 \
 && D=/parts/oauth-blank.ext4 \
 && truncate -s 16M "$D" \
 && E2FSPROGS_FAKE_TIME=1 mkfs.ext4 -q -F -U 00000000-0000-4000-8000-000000000001 \
      -E root_owner=0:0,hash_seed=00000000-0000-4000-8000-000000000002 "$D" \
 && test "$(stat -c %s "$D")" = 16777216 \
 && chmod 0644 "$D"

FROM scratch AS parts-darwin-arm64
COPY --from=assemble-darwin-arm64 /parts/ /

# ------------------------------------------------- darwin-arm64 test image
#
# Test-only: the agent test image of the macOS VM suite (`make
# vm-test-image-darwin-arm64`, scripts/vm-test-image.ts). Never a part, never
# in a release archive; the `parts` and `parts-darwin-arm64` targets read
# none of these stages. The image is the Linux suite's (tests/runtime/vm/
# fixture.ts `agentImageTree`, copied into the context as test-image-tree/)
# with the guest test tools built for arm64, made here because macOS ships no
# mkfs.ext4. Files belong to uid 1000 (the agent), as when a uid-1000
# developer makes the Linux image.

FROM rust-arm64 AS test-tools-arm64
RUN --network=none set -eu \
 && T=aarch64-unknown-linux-musl \
 && cargo build --release --locked --offline --target "${T}" -p vsockbridge --examples \
 && mkdir -p /tools \
 && for tool in guest_mux_open guest_bridge_kill; do \
      out="target/${T}/release/examples/${tool}"; \
      readelf -hW "${out}" | grep -q 'Machine: *AArch64'; \
      install -m 0755 "${out}" "/tools/${tool}"; \
    done

FROM ${RUNFREE_VM_UBUNTU_IMAGE} AS test-image-build-darwin-arm64
COPY test-image-tree/ /tree/
COPY --from=test-tools-arm64 /tools/ /tree/rftest/
RUN --network=none set -eu \
 && chown -hR 1000:1000 /tree \
 && mkdir /out \
 && mkfs.ext4 -q -F -E root_owner=0:0 -d /tree /out/agent-test.ext4 64M

FROM scratch AS test-image-darwin-arm64
COPY --from=test-image-build-darwin-arm64 /out/ /
