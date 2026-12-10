#!/usr/bin/python3 -I
"""Root-owned, socket-activated MFS100 verification broker.

The PAM client sends a fixed VERIFY service request. For KDE, the daemon binds
PAM_USER to the kernel SO_PEERCRED UID. For sudo, the helper is root-run; the
daemon accepts only a root peer and resolves the requested PAM_USER account.
The client also requires PAM_USER == PAM_RUSER, and a non-root peer cannot use
the sudo path. The daemon invokes only the fixed verifier with verify-only args.
"""
from __future__ import annotations

import os
import pwd
import re
import signal
import socket
import stat
import struct
import subprocess
import syslog
import time
from pathlib import Path

SOCKET_PATH = "/run/mfs100-auth.sock"
AUTH_PROGRAM = Path("/usr/local/lib/mfs-auth/mfs_auth.py")
FAILLOCK_PROGRAM = Path("/usr/bin/faillock")
PYTHON = "/usr/bin/python3"
MIN_UID = 1000
PROCESS_TIMEOUT = 4.5
SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
}
USER_RE = re.compile(r"\A[a-zA-Z0-9_.-]{1,64}\Z")


def log(message: str, priority: int = syslog.LOG_WARNING) -> None:
    try:
        syslog.openlog("mfs100-authd", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
        syslog.syslog(priority, message.replace("\n", " ").replace("\r", " ")[:400])
    except Exception:
        pass


def trusted_program(path: Path) -> bool:
    """Require a root-owned, non-group/world-writable file and parent chain."""
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o022):
            return False
        for parent in path.parents:
            pst = parent.lstat()
            if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0 or (stat.S_IMODE(pst.st_mode) & 0o022):
                return False
        return True
    except OSError:
        return False


def stop_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    if proc.stdout is not None:
        proc.stdout.close()


def reset_faillock(username: str) -> bool:
    """Clear the caller's faillock tally after successful sudo fingerprint auth."""
    if not trusted_program(FAILLOCK_PROGRAM):
        log("faillock utility is missing or not root-owned/non-writable")
        return False
    try:
        result = subprocess.run(
            [str(FAILLOCK_PROGRAM), "--user", username, "--reset"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env=SAFE_ENV,
            close_fds=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"could not reset faillock tally for {username}: {exc}")
        return False
    if result.returncode != 0:
        log(f"faillock reset failed for {username} (exit {result.returncode})")
        return False
    log(f"cleared faillock tally after fingerprint sudo authentication for {username}", syslog.LOG_INFO)
    return True


def verify_uid(peer_uid: int, service: str, requested_user: str) -> bool:
    """Verify a KDE peer as itself, or a root sudo peer for PAM_USER.

    KDE callers cannot select another account: the requested name must match
    SO_PEERCRED. For sudo, pam_exec is launched by the root-owned sudo PAM
    process, so the peer must be UID 0 and the unprivileged PAM client has
    already required PAM_USER == PAM_RUSER. Root is trusted to request a user;
    a non-root peer can never use the sudo branch.
    """
    if service not in {"kde", "kde-fingerprint", "sudo"}:
        log(f"rejected unsupported PAM service {service!r}")
        return False
    if not USER_RE.fullmatch(requested_user):
        log("rejected malformed requested account")
        return False

    try:
        if service == "sudo":
            if peer_uid != 0:
                log(f"rejected non-root peer UID {peer_uid} for sudo")
                return False
            account = pwd.getpwnam(requested_user)
            if account.pw_uid < MIN_UID:
                log(f"rejected non-desktop sudo account {requested_user!r}")
                return False
        else:
            if peer_uid < MIN_UID:
                log(f"rejected non-desktop UID {peer_uid}")
                return False
            account = pwd.getpwuid(peer_uid)
            if account.pw_name != requested_user:
                log(f"rejected KDE account mismatch for peer UID {peer_uid}")
                return False
    except KeyError:
        log(f"requested account {requested_user!r} has no passwd entry")
        return False

    if not USER_RE.fullmatch(account.pw_name):
        log("rejected account with unsupported username")
        return False
    if os.geteuid() != 0:
        log("verification daemon is not running as root")
        return False
    if not trusted_program(AUTH_PROGRAM):
        log("authentication program is missing or not root-owned/non-writable")
        return False

    command = [
        PYTHON, "-I", str(AUTH_PROGRAM), "--user", account.pw_name,
        "verify", "--tries", "1", "--angles", "0,180",
    ]
    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env=SAFE_ENV,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        log(f"could not start verifier: {exc}")
        return False

    try:
        out, _ = proc.communicate(timeout=PROCESS_TIMEOUT)
        result = proc.returncode
        for line in out[:4096].decode("utf-8", "replace").splitlines():
            if line.startswith("MFS100: score"):
                log(f"UID {account.pw_uid}: {line[:120]}", syslog.LOG_INFO)
    except subprocess.TimeoutExpired:
        stop_process_group(proc)
        log(f"fingerprint verification timed out for UID {account.pw_uid}")
        return False

    if result == 0:
        if service == "sudo" and not reset_faillock(account.pw_name):
            log(f"fingerprint matched for sudo UID {account.pw_uid}, but faillock tally reset failed")
            return False
        log(f"fingerprint match for UID {account.pw_uid} via {service}", syslog.LOG_INFO)
        return True
    log(f"fingerprint not accepted for UID {account.pw_uid}")
    return False


def handle_connection(conn: socket.socket) -> None:
    conn.settimeout(1.0)
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        request = bytearray()
        while len(request) < 128 and not request.endswith(b"\n"):
            part = conn.recv(min(32, 128 - len(request)))
            if not part:
                break
            request.extend(part)
        try:
            request_text = bytes(request).decode("ascii", errors="strict").strip()
            parts = request_text.split()
            if len(parts) != 3:
                raise ValueError("wrong request field count")
            command, service, requested_user = parts
        except (UnicodeDecodeError, ValueError):
            log("rejected malformed broker request")
            conn.sendall(b"NO\n")
            return
        if command != "VERIFY" or service not in {"kde", "kde-fingerprint", "sudo"}:
            log("rejected unsupported broker request")
            conn.sendall(b"NO\n")
            return
        accepted = verify_uid(uid, service, requested_user)
        conn.sendall(b"OK\n" if accepted else b"NO\n")
    except (OSError, TimeoutError, struct.error) as exc:
        log(f"broker request failed: {exc}")
        try:
            conn.sendall(b"NO\n")
        except OSError:
            pass


def main() -> int:
    if os.geteuid() != 0:
        log("daemon must run as root")
        return 1
    try:
        listen_pid = int(os.environ.get("LISTEN_PID", "0"))
        listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return 1
    if listen_pid != os.getpid() or listen_fds != 1:
        log("daemon must be started by the mfs100-auth.socket unit")
        return 1

    try:
        listener = socket.socket(fileno=3)
        if listener.family != socket.AF_UNIX or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
            raise RuntimeError("unexpected activation socket type")
        if listener.getsockname() != SOCKET_PATH:
            raise RuntimeError("unexpected activation socket path")
    except (OSError, RuntimeError) as exc:
        log(f"invalid systemd activation socket: {exc}")
        return 1

    log("MFS100 verification broker started", syslog.LOG_INFO)
    while True:
        try:
            conn, _ = listener.accept()
        except OSError as exc:
            log(f"socket accept failed: {exc}")
            time.sleep(0.2)
            continue
        with conn:
            handle_connection(conn)


if __name__ == "__main__":
    raise SystemExit(main())
