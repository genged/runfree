# Test-only: runs its arguments under a new pseudo-terminal, copies stdin and
# stdout through, and exits with the command's exit code (128 + signal when a
# signal ended it). The macOS stand-in for util-linux `script -qfec` in
# cli-live.ts: BSD `script` refuses an stdin that is not a terminal, and
# `pty.spawn` does not return on macOS when stdin is a pipe that stays open.
import os, pty, select, sys
pid, master = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
fds = [master, 0]
status = None
while True:
    ready, _, _ = select.select(fds, [], [], 0.1)
    if master in ready:
        try:
            data = os.read(master, 65536)
        except OSError:
            data = b""
        if data:
            os.write(1, data)
            continue
        if status is not None:
            break
    if 0 in ready:
        data = os.read(0, 65536)
        if data:
            os.write(master, data)
        else:
            fds.remove(0)
    if status is None:
        done, st = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            status = st
    elif master not in ready:
        break
code = os.waitstatus_to_exitcode(status)
sys.exit(128 - code if code < 0 else code)
