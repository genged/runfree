# Agent VM init after the lock (VM runtime spec VM-AG-3). Runs from /run/rf,
# Runfree's tmpfs, with Runfree's busybox only, never the image's own tools.
#
# Boot (no argument): devpts, /dev/shm, /tmp, the hostname and /etc/hosts
# (`docker export` leaves /etc/hosts empty: Docker bind-mounts its own at
# run time), loopback, then `vsockbridge agent`, which finds its two
# virtio-serial ports by name (`rf.ctl`, `rf.net` under
# /sys/class/virtio-ports) and listens for egress on 127.0.0.1:61080. The
# host knows the guest is ready when an exec connects (VM-AG-4).
#
# `install-ca` (a root exec from the host before the session starts,
# packages/cli/src/vm/session-env.ts `guestCaInstall`): stdin is the project
# proxy CA certificate, never its key. Writes /etc/proxy-ca/proxy-ca.crt and
# /etc/proxy-ca/ca-bundle.crt (the image's roots, then the proxy CA), the
# files the session env names, as the Docker backend's /etc/proxy-ca mount
# holds them. The agent may be root in its VM (D8): these files are trust
# for its own tools, not a boundary.
B=/run/rf/busybox

if [ "$1" = install-ca ]; then
  P=/etc/proxy-ca
  ROOTS=/etc/ssl/certs/ca-certificates.crt
  umask 022
  $B rm -rf "$P" && $B mkdir -p "$P" || exit 1
  $B head -c 65536 > "$P/proxy-ca.crt" || exit 1
  $B grep -q -e '-----BEGIN CERTIFICATE-----' "$P/proxy-ca.crt" || exit 1
  {
    if [ -f "$ROOTS" ]; then $B cat "$ROOTS" && echo; fi
    $B cat "$P/proxy-ca.crt"
  } > "$P/ca-bundle.tmp" && $B mv -f "$P/ca-bundle.tmp" "$P/ca-bundle.crt" || exit 1
  exit 0
fi

$B mkdir -p /dev/pts /dev/shm /etc
$B mount -t devpts -o newinstance,ptmxmode=0666,mode=0620 devpts /dev/pts
$B ln -sf pts/ptmx /dev/ptmx
$B mount -t tmpfs -o mode=1777 shm /dev/shm
$B mount -t tmpfs -o mode=1777 tmp /tmp
$B hostname runfree
echo runfree > /etc/hostname
printf '127.0.0.1\tlocalhost runfree\n::1\tlocalhost ip6-localhost ip6-loopback\n' > /etc/hosts
$B ip link set lo up
exec /run/rf/vsockbridge agent
