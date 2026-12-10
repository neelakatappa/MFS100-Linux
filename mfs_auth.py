#!/usr/bin/python3 -I
"""Capture, enrol and verify Mantra MFS100 fingerprints on Linux.

Templates are minutiae files produced by NIST NBIS (mindtct); matching is
performed by bozorth3.  Production templates live under /var/lib/mfs-auth/<uid>/
and are root-owned.  This program intentionally has no password-handling code.

Examples (run as root):
  mfs_auth.py --user alice enroll right-index
  mfs_auth.py --user alice calibrate right-index
  mfs_auth.py --user alice verify --tries 1
  mfs_auth.py --debug --user alice verify      # frame, minutiae and score diagnostics on stderr

The PAM helper calls `verify` with a fixed user, database root, timeout and
threshold.  Do not make this file or its parent directories writable by users.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

import numpy as np
from PIL import Image


# Device/protocol values from the MFS100 USB capture used by the original code.
VID, PID, EP_IN = 0x2C0F, 0x1005, 0x82
W, BLOCK_ROWS, PERIOD = 1280, 640, 917504
WRAP, IMG_ROWS = 80, 560
X0, X1 = 80, 1040
SCALE = 0.36
STREAM_BYTES = 10 * 1024 * 1024
MAX_RAW_BYTES = STREAM_BYTES + 32768
MAX_CAPTURE_SECONDS = 6.0
USB_READ_TIMEOUT_MS = 1000
SKIP_FRAMES = 2
MIN_FG = 0.25
MIN_MINUTIAE = 25
DEFAULT_THRESHOLD = 40  # Must be empirically calibrated; not a security guarantee.
MAX_TEMPLATE_BYTES = 1024 * 1024
MAX_TEMPLATES_PER_USER = 48
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DB_ROOT = Path("/var/lib/mfs-auth")
LOCK_FILE = Path("/run/mfs100-auth.lock")
MARK = re.compile(b"\xff\x00.\x00\xff", re.S)
FINGER_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}\Z")

DEBUG = False

PROMPTS = (
    "centre of the finger pad",
    "slightly to the left",
    "slightly to the right",
    "slightly higher (more fingertip)",
    "slightly lower (more joint side)",
    "centre again, lighter pressure",
)


def dbg(message: str) -> None:
    """Diagnostic output on stderr (enabled with --debug)."""
    if DEBUG:
        print(f"[debug {time.strftime('%H:%M:%S')}] {message}", file=sys.stderr)


class AuthError(Exception):
    """Expected operational/security error; callers must fail closed."""


def _safe_environment() -> dict[str, str]:
    return {"PATH": SAFE_PATH, "LANG": "C", "LC_ALL": "C"}


def _run_tool(name: str, args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess[str]:
    exe = shutil.which(name, path=SAFE_PATH)
    if not exe or not os.path.isabs(exe):
        raise AuthError(f"required NBIS program not found: {name}")
    try:
        result = subprocess.run(
            [exe, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            close_fds=True,
            cwd="/",
            env=_safe_environment(),
        )
    except subprocess.TimeoutExpired as exc:
        raise AuthError(f"{name} timed out") from exc
    except OSError as exc:
        raise AuthError(f"could not execute {name}: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:500]
        raise AuthError(f"{name} failed (exit {result.returncode})" + (f": {detail}" if detail else ""))
    return result


def need_nbis() -> None:
    for tool in ("mindtct", "bozorth3"):
        if shutil.which(tool, path=SAFE_PATH) is None:
            raise AuthError(f"{tool} not found; install NIST NBIS and ensure it is in {SAFE_PATH}")


def _lstat(path: Path) -> os.stat_result:
    try:
        return path.lstat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise AuthError(f"cannot inspect {path}: {exc}") from exc


def _require_root_owned_directory(path: Path, *, create: bool = False) -> None:
    if create:
        try:
            path.mkdir(mode=0o700, parents=False, exist_ok=True)
        except OSError as exc:
            raise AuthError(f"cannot create directory {path}: {exc}") from exc
        try:
            os.chmod(path, 0o700, follow_symlinks=False)
        except OSError as exc:
            raise AuthError(f"cannot secure directory {path}: {exc}") from exc
    try:
        st = _lstat(path)
    except FileNotFoundError as exc:
        raise AuthError(f"fingerprint database is missing: {path}") from exc
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise AuthError(f"database path is not a real directory: {path}")
    if st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o077):
        raise AuthError(f"database directory must be root-owned with mode 0700: {path}")


def _require_root_owned_file(path: Path, *, max_bytes: int = MAX_TEMPLATE_BYTES) -> None:
    try:
        st = _lstat(path)
    except OSError as exc:
        raise AuthError(f"cannot inspect template {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise AuthError(f"template is not a regular file: {path.name}")
    if st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o177):
        raise AuthError(f"template must be root-owned and readable only by root: {path.name}")
    if st.st_size <= 0 or st.st_size > max_bytes:
        raise AuthError(f"template has an invalid size: {path.name}")


def _account_for_user(username: str) -> pwd.struct_passwd:
    if not username or len(username) > 64 or "\x00" in username or "\n" in username:
        raise AuthError("invalid account name")
    try:
        account = pwd.getpwnam(username)
    except KeyError as exc:
        raise AuthError("the PAM account does not resolve through the system account database") from exc
    if account.pw_uid == 0:
        raise AuthError("fingerprint authentication for root is disabled")
    return account


def _user_db(username: str, *, create: bool = False) -> Path:
    if os.geteuid() != 0:
        raise AuthError("enrolment and database access must run as root")
    account = _account_for_user(username)
    _require_root_owned_directory(DB_ROOT, create=create)
    user_dir = DB_ROOT / str(account.pw_uid)
    existed = user_dir.exists()
    _require_root_owned_directory(user_dir, create=create)

    # Bind a numeric UID directory to the account name as well. This prevents
    # stale templates from silently transferring if a deleted UID is reused.
    marker = user_dir / ".account"
    if marker.exists():
        _require_root_owned_file(marker, max_bytes=4096)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(marker, flags)
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                record = json.load(handle)
        except (OSError, ValueError, UnicodeError) as exc:
            raise AuthError("account marker is unreadable or malformed") from exc
        if record != {"uid": account.pw_uid, "username": account.pw_name}:
            raise AuthError("fingerprint database belongs to a different account identity")
    elif create:
        try:
            existing_entries = list(os.scandir(user_dir))
        except OSError as exc:
            raise AuthError("cannot inspect user fingerprint directory") from exc
        if existed and existing_entries:
            raise AuthError("existing fingerprint directory has no account marker; migrate or re-enrol it manually")
        payload = json.dumps({"uid": account.pw_uid, "username": account.pw_name}, separators=(",", ":")).encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(marker, flags, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise AuthError("could not create account marker") from exc
    else:
        raise AuthError("fingerprint database has no account marker; enrol this account first")
    return user_dir


def _validate_finger_name(name: str) -> str:
    if not FINGER_RE.fullmatch(name or ""):
        raise AuthError("finger name must use 1-32 letters, numbers, '_' or '-'")
    return name


def acquire_scanner_lock():
    """Serialize scanner access across simultaneous PAM attempts."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(LOCK_FILE, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o077):
            os.close(fd)
            raise AuthError("scanner lock has unsafe ownership or permissions")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise AuthError("scanner is already being used by another authentication") from exc
        return fd
    except AuthError:
        raise
    except OSError as exc:
        raise AuthError(f"cannot acquire scanner lock: {exc}") from exc


@contextmanager
def scanner_lock():
    fd = acquire_scanner_lock()
    try:
        yield
    finally:
        os.close(fd)


# ------------------------------------------------------------------ scanner

def read_stream(from_file: Optional[str] = None) -> bytes:
    if from_file:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(from_file, flags)
            file_stat = os.fstat(fd)
            if not stat.S_ISREG(file_stat.st_mode):
                os.close(fd)
                raise AuthError("raw capture source must be a regular file")
            with os.fdopen(fd, "rb") as handle:
                data = handle.read(MAX_RAW_BYTES + 1)
        except OSError as exc:
            raise AuthError(f"cannot read raw capture file: {exc}") from exc
        if len(data) > MAX_RAW_BYTES:
            raise AuthError("raw capture file exceeds the permitted size")
        dbg(f"read {len(data)} bytes from {from_file}")
        return data

    try:
        import usb.core
        import usb.util
    except ImportError as exc:
        raise AuthError("PyUSB is missing; install the Python USB package") from exc

    try:
        device = usb.core.find(idVendor=VID, idProduct=PID)
    except usb.core.USBError as exc:
        raise AuthError(f"could not enumerate USB devices: {exc}") from exc
    if device is None:
        raise AuthError("MFS100 not found; check the USB cable and device permissions")
    dbg(f"scanner found on bus {device.bus} address {device.address}")

    detached_kernel_driver = False
    claimed = False
    started = False
    chunks: list[bytes] = []
    total = 0
    try:
        try:
            device.set_configuration()
        except usb.core.USBError:
            # Some firmware/host combinations already have the configuration set.
            pass

        try:
            if device.is_kernel_driver_active(0):
                device.detach_kernel_driver(0)
                detached_kernel_driver = True
        except (NotImplementedError, AttributeError):
            pass

        usb.util.claim_interface(device, 0)
        claimed = True
        device.ctrl_transfer(0x40, 0xBB, 0, 0, timeout=2000)
        started = True
        device.ctrl_transfer(0x40, 0xBC, 0, 0, timeout=2000)

        t_start = time.monotonic()
        deadline = t_start + MAX_CAPTURE_SECONDS
        while total < STREAM_BYTES and time.monotonic() < deadline:
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            try:
                chunk = bytes(device.read(EP_IN, 32768, timeout=min(USB_READ_TIMEOUT_MS, remaining_ms)))
            except usb.core.USBTimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_RAW_BYTES:
                raise AuthError("scanner returned more data than the configured capture limit")
    except AuthError:
        raise
    except usb.core.USBError as exc:
        raise AuthError(f"USB communication with MFS100 failed: {exc}") from exc
    finally:
        if started:
            try:
                device.ctrl_transfer(0x40, 0xBD, 0, 0, timeout=1000)
            except Exception:
                pass
        if claimed:
            try:
                usb.util.release_interface(device, 0)
            except Exception:
                pass
        if detached_kernel_driver:
            try:
                device.attach_kernel_driver(0)
            except Exception:
                pass
        try:
            usb.util.dispose_resources(device)
        except Exception:
            pass

    if not chunks:
        raise AuthError("scanner returned no image data")
    dbg(f"read {total} bytes in {time.monotonic() - t_start:.2f}s")
    return b"".join(chunks)


def split_frames(buf: bytes) -> list[np.ndarray]:
    if not buf or len(buf) > MAX_RAW_BYTES:
        return []
    marks = [match.start() for match in MARK.finditer(buf)]
    # Prevent pathological marker-heavy input from causing excess work.
    if len(marks) > 512:
        return []
    mark_set = set(marks)
    good = [pos for pos in marks if (pos + PERIOD in mark_set) or (pos - PERIOD in mark_set)]
    if not good:
        good = marks[:1]
    frames: list[np.ndarray] = []
    expected = W * BLOCK_ROWS
    for pos in good:
        start = pos + 5
        end = pos + PERIOD
        block = buf[start:end]
        if len(block) >= expected:
            frames.append(np.frombuffer(block[:expected], dtype=np.uint8).reshape(BLOCK_ROWS, W))
    return frames


# --------------------------------------------------------------- image work

def box(array: np.ndarray, radius: int) -> np.ndarray:
    width = 2 * radius + 1
    padded = np.pad(array, ((radius, radius), (radius, radius)), mode="edge")
    cumulative = np.cumsum(padded, axis=0, dtype=np.float64)
    cumulative = np.concatenate([np.zeros((1, cumulative.shape[1])), cumulative])
    vertical = (cumulative[width:] - cumulative[:-width]) / width
    cumulative = np.cumsum(vertical, axis=1)
    cumulative = np.concatenate([np.zeros((vertical.shape[0], 1)), cumulative], axis=1)
    return ((cumulative[:, width:] - cumulative[:, :-width]) / width).astype(np.float32)


def process(frame: np.ndarray) -> tuple[Image.Image, np.ndarray]:
    """Convert one raw 640x1280 block into an NBIS-friendly image and mask."""
    if frame.shape != (BLOCK_ROWS, W) or frame.dtype != np.uint8:
        raise AuthError("scanner frame has an unexpected shape or type")
    array = np.roll(frame.astype(np.float32), WRAP, axis=0)[:IMG_ROWS, X0:X1]
    foreground = box(array, 8) > 25
    local_mean = box(box(array, 10), 10)
    difference = array - local_mean
    local_std = np.sqrt(np.maximum(box(box(difference * difference, 10), 10), 0)) + 1.0
    normalised = np.clip(128 + 60 * difference / local_std, 0, 255)
    normalised = 255 - normalised  # NBIS expects dark ridges on a light background.
    normalised[~foreground] = 255
    image = Image.fromarray(normalised.astype(np.uint8))
    size = (max(1, int(image.width * SCALE)), max(1, int(image.height * SCALE)))
    image = image.resize(size, Image.Resampling.LANCZOS)
    mask = np.asarray(
        Image.fromarray((foreground * 255).astype(np.uint8)).resize(size, Image.Resampling.BILINEAR)
    ) > 127
    return image, mask


def sharpness(image: Image.Image, foreground: np.ndarray) -> float:
    array = np.asarray(image, dtype=np.float32)
    gy, gx = np.gradient(array)
    gradient = np.hypot(gx, gy)
    return float(gradient[foreground].mean()) if foreground.any() else 0.0


def ridge_period(image: Image.Image, foreground: np.ndarray) -> Optional[float]:
    array = np.asarray(image, dtype=np.float32)
    size = 48
    window = np.outer(np.hanning(size), np.hanning(size))
    accumulated = np.zeros((size, size // 2 + 1), dtype=np.float64)
    count = 0
    for y in range(0, array.shape[0] - size, 16):
        for x in range(0, array.shape[1] - size, 16):
            if foreground[y:y + size, x:x + size].mean() > 0.95:
                patch = array[y:y + size, x:x + size]
                accumulated += np.abs(np.fft.rfft2((patch - patch.mean()) * window)) ** 2
                count += 1
    if not count:
        return None
    fy = np.fft.fftfreq(size)[:, None]
    fx = np.fft.rfftfreq(size)[None, :]
    radius = np.hypot(fy, fx)
    band = (radius > 1 / 20) & (radius < 1 / 5)
    accumulated[~band] = 0
    peak = np.unravel_index(np.argmax(accumulated), accumulated.shape)
    distance = float(radius[peak])
    return 1.0 / distance if distance > 0 else None


def best_image(buf: bytes, skip: int = SKIP_FRAMES):
    frames = split_frames(buf)
    best = None
    dbg(f"{len(frames)} frames found; ignoring the first {skip} (warm-up)")
    for index, frame in enumerate(frames[skip:], start=skip):
        image, foreground = process(frame)
        coverage = float(foreground.mean())
        if coverage < MIN_FG:
            dbg(f"frame {index}: finger area {coverage:.0%} is below {MIN_FG:.0%}; skipped")
            continue
        quality = sharpness(image, foreground) * coverage
        dbg(f"frame {index}: finger area {coverage:.0%}, quality {quality:.1f}")
        if best is None or quality > best[0]:
            best = (quality, image, foreground, coverage)
    return best, len(frames)


# ------------------------------------------------------------------- NBIS

def extract(image_path: Path, output_root: Path) -> tuple[Path, int]:
    _run_tool("mindtct", [str(image_path), str(output_root)], timeout=10.0)
    xyt_path = Path(str(output_root) + ".xyt")
    try:
        st = xyt_path.lstat()
    except OSError as exc:
        raise AuthError("mindtct did not create an XYT template") from exc
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_TEMPLATE_BYTES:
        raise AuthError("mindtct created an invalid XYT template")
    try:
        with xyt_path.open("r", encoding="ascii", errors="strict") as handle:
            lines = sum(1 for line in handle if line.strip())
    except (OSError, UnicodeError) as exc:
        raise AuthError("could not read the XYT template") from exc
    dbg(f"mindtct: {lines} minutiae in {xyt_path.name}")
    return xyt_path, lines


def score(probe_xyt: Path, gallery_xyt: Path) -> int:
    result = _run_tool("bozorth3", [str(probe_xyt), str(gallery_xyt)], timeout=5.0)
    first = result.stdout.strip().split()
    if not first:
        raise AuthError("bozorth3 returned no match score")
    try:
        value = int(first[0])
    except ValueError as exc:
        raise AuthError("bozorth3 returned an invalid match score") from exc
    if value < 0 or value > 100000:
        raise AuthError("bozorth3 returned an out-of-range match score")
    dbg(f"bozorth3: {probe_xyt.name} vs {gallery_xyt.parent.name}/{gallery_xyt.name} = {value}")
    return value


# -------------------------------------------------------------- DB handling

def finger_dirs(db: Path, finger: Optional[str] = None) -> list[Path]:
    _require_root_owned_directory(db)
    names: list[Path] = []
    if finger:
        _validate_finger_name(finger)
        candidate = db / finger
        try:
            st = candidate.lstat()
        except FileNotFoundError:
            return []
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise AuthError(f"finger template path is not a directory: {finger}")
        _require_root_owned_directory(candidate)
        return [candidate]

    try:
        entries = sorted(os.scandir(db), key=lambda entry: entry.name)
        for entry in entries:
            if entry.name.startswith("."):
                continue  # Ignore in-progress/backup enrolment directories.
            if not FINGER_RE.fullmatch(entry.name):
                raise AuthError("unexpected entry in the fingerprint database")
            if not entry.is_dir(follow_symlinks=False):
                raise AuthError("finger database contains a non-directory entry")
            directory = db / entry.name
            _require_root_owned_directory(directory)
            names.append(directory)
    except OSError as exc:
        raise AuthError(f"cannot list fingerprint database: {exc}") from exc
    return names


def templates(db: Path, finger: Optional[str] = None) -> list[Path]:
    output: list[Path] = []
    for directory in finger_dirs(db, finger):
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
            for entry in entries:
                if not entry.name.endswith(".xyt"):
                    # Non-template NBIS artifacts are not expected in the final DB.
                    raise AuthError("unexpected non-template file in the fingerprint database")
                if not re.fullmatch(r"[0-9]{2}\.xyt", entry.name):
                    raise AuthError("unexpected template filename in the fingerprint database")
                path = directory / entry.name
                _require_root_owned_file(path)
                output.append(path)
        except OSError as exc:
            raise AuthError(f"cannot read fingerprint templates: {exc}") from exc
    if len(output) > MAX_TEMPLATES_PER_USER:
        raise AuthError("too many enrolled templates for this account")
    return output


def capture_template(
    destination: Path,
    skip: int,
    from_file: Optional[str],
    *,
    diagnostic: bool = False,
    image_destination: Optional[Path] = None,
) -> tuple[int, Optional[float], float]:
    raw = read_stream(from_file)
    best, frame_count = best_image(raw, skip)
    if best is None:
        raise AuthError(f"no usable finger image in {frame_count} frames; reposition the finger")

    _, image, foreground, coverage = best
    with tempfile.TemporaryDirectory(prefix="mfs100-capture-") as temp_name:
        temp_dir = Path(temp_name)
        image_path = temp_dir / "probe.jpg"
        root = temp_dir / "probe"
        image.save(image_path, quality=95, dpi=(500, 500))
        if image_destination is not None:
            image.save(image_destination, quality=95, dpi=(500, 500))
        xyt_path, minutiae = extract(image_path, root)
        if minutiae < MIN_MINUTIAE:
            raise AuthError(f"only {minutiae} minutiae were detected; reposition the finger")
        if destination:
            shutil.copyfile(xyt_path, destination)
            os.chmod(destination, 0o600)
        period = ridge_period(image, foreground) if diagnostic else None
    return minutiae, period, coverage


def calibrate_templates(xyt_paths: list[Path]) -> list[int]:
    values: list[int] = []
    for index, first in enumerate(xyt_paths):
        for second in xyt_paths[index + 1:]:
            values.append(score(first, second))
    return values


def score_matrix(xyt_paths: list[Path]) -> list[list[int]]:
    size = len(xyt_paths)
    matrix = [[0] * size for _ in range(size)]
    for i in range(size):
        for j in range(i + 1, size):
            matrix[i][j] = matrix[j][i] = score(xyt_paths[i], xyt_paths[j])
    return matrix


def _replace_enrolment(stage: Path, target: Path) -> None:
    backup: Optional[Path] = None
    if target.exists():
        _require_root_owned_directory(target)
        backup = target.parent / f".{target.name}.backup-{os.getpid()}-{time.monotonic_ns()}"
        os.rename(target, backup)
    try:
        os.rename(stage, target)
    except Exception:
        if backup is not None and backup.exists() and not target.exists():
            os.rename(backup, target)
        raise
    if backup is not None:
        shutil.rmtree(backup)


# ---------------------------------------------------------------- commands

def cmd_enroll(args) -> int:
    need_nbis()
    _validate_finger_name(args.finger)
    if args.from_file:
        raise AuthError("offline --from-file enrolment is disabled; repeated raw data would create duplicate templates")
    db = _user_db(args.user, create=True)
    target = db / args.finger
    if target.exists():
        _require_root_owned_directory(target)
        if not args.yes and input(f"'{args.finger}' already enrolled. Replace it? [y/N] ").strip().lower() != "y":
            return 1

    stage = Path(tempfile.mkdtemp(prefix=f".{args.finger}.enroll-", dir=db))
    os.chmod(stage, 0o700)
    succeeded = False
    try:
        print(
            f"Enrolling {args.finger!r} for account {args.user!r}: {args.captures} captures.\n"
            "Lift the finger between captures and move it slightly each time."
        )
        done = 0
        with scanner_lock():
            while done < args.captures:
                hint = PROMPTS[done % len(PROMPTS)]
                input(f"\nCapture {done + 1}/{args.captures}: place finger ({hint}), then press Enter ")
                try:
                    destination = stage / f"{done + 1:02d}.xyt"
                    minutiae, period, coverage = capture_template(
                        destination, args.skip, None, diagnostic=True
                    )
                    print(
                        f"  accepted: finger area {coverage:.0%}, {minutiae} minutiae, "
                        f"ridge period {period:.1f}px" if period else
                        f"  accepted: finger area {coverage:.0%}, {minutiae} minutiae"
                    )
                    done += 1
                except AuthError as exc:
                    print(f"  capture rejected: {exc}", file=sys.stderr)
                    retry = input("  Press Enter to retry, or type 'q' to cancel: ").strip().lower()
                    if retry == "q":
                        break
        if done < 2:
            raise AuthError("at least two good captures are required; existing enrolment was preserved")

        staged_templates = sorted(stage.glob("[0-9][0-9].xyt"))
        matrix = score_matrix(staged_templates)
        genuine_scores = [matrix[i][j] for i in range(len(matrix)) for j in range(i + 1, len(matrix))]
        if not genuine_scores:
            raise AuthError("could not calculate genuine-match scores")
        print(
            f"Genuine sample scores: min {min(genuine_scores)}, "
            f"median {int(np.median(genuine_scores))}, max {max(genuine_scores)}"
        )
        # Captures at deliberately different placements overlap less, so
        # require every template to match at least one other, not all of them.
        isolated = [
            staged_templates[i].name
            for i in range(len(matrix))
            if max(score_ij for j, score_ij in enumerate(matrix[i]) if j != i) < args.threshold
        ]
        if isolated:
            raise AuthError(
                f"capture(s) {', '.join(isolated)} do not match any other capture at threshold "
                f"{args.threshold}; enrolment not installed. Re-capture those placements with "
                "firmer contact or more overlap with the others."
            )

        _replace_enrolment(stage, target)
        succeeded = True
        print(f"Enrolled {done} templates for {args.user!r} in {target}")
        return 0
    finally:
        if not succeeded and stage.exists():
            shutil.rmtree(stage, ignore_errors=True)


def cmd_calibrate(args) -> int:
    need_nbis()
    _validate_finger_name(args.finger)
    db = _user_db(args.user)
    xyt_paths = templates(db, args.finger)
    if len(xyt_paths) < 2:
        raise AuthError("at least two enrolled templates are required")
    values = calibrate_templates(xyt_paths)
    print(
        f"Genuine-match scores across {len(xyt_paths)} templates: "
        f"min {min(values)}, median {int(np.median(values))}, max {max(values)}"
    )
    print(f"Current threshold: {args.threshold}. This is not a false-acceptance test.")
    if min(values) < args.threshold:
        print("Note: some pairs score below the threshold. That is normal for captures at different "
              "placements, but each capture should match at least one other.")
    return 0


def _parse_angles(value: str) -> list[int]:
    try:
        angles = [int(part.strip()) for part in value.split(",") if part.strip()]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("angles must be comma-separated integers") from exc
    if not angles or len(angles) > 8 or any(angle < -180 or angle > 180 for angle in angles):
        raise argparse.ArgumentTypeError("provide 1-8 angles between -180 and 180 degrees")
    if len(set(angles)) != len(angles):
        raise argparse.ArgumentTypeError("duplicate angles are not allowed")
    return angles


def rotated_xyt(image_path: Path, angle: int, root: Path) -> Path:
    with Image.open(image_path) as original:
        rotated = original.rotate(angle, expand=True, fillcolor=255, resample=Image.Resampling.BICUBIC)
        rotated_path = Path(str(root) + ".jpg")
        rotated.save(rotated_path, quality=95, dpi=(500, 500))
    xyt_path, minutiae = extract(rotated_path, root)
    if minutiae < MIN_MINUTIAE:
        raise AuthError(f"rotated image at {angle} degrees produced too few minutiae")
    return xyt_path


def cmd_verify(args) -> int:
    need_nbis()
    db = _user_db(args.user)
    gallery = templates(db, args.finger)
    if not gallery:
        raise AuthError("no fingerprint templates enrolled for this account")

    with scanner_lock():
        for attempt in range(args.tries):
            print(f"MFS100: place an enrolled finger on the scanner ({attempt + 1}/{args.tries})...", file=sys.stderr)
            try:
                with tempfile.TemporaryDirectory(prefix="mfs100-verify-") as temp_name:
                    temp_dir = Path(temp_name)
                    probe_xyt = temp_dir / "probe.xyt"
                    image_path = temp_dir / "probe.jpg"
                    keep_image = any(angle != 0 for angle in args.angles)
                    capture_template(
                        probe_xyt,
                        args.skip,
                        args.from_file,
                        image_destination=image_path if keep_image else None,
                    )

                    best_score = -1
                    best_angle = 0
                    for angle in args.angles:
                        if angle == 0:
                            candidate = probe_xyt
                        else:
                            if not image_path.exists():
                                raise AuthError("rotation image is unavailable")
                            try:
                                candidate = rotated_xyt(image_path, angle, temp_dir / f"probe-r{angle}")
                            except AuthError as exc:
                                dbg(f"skipping rotation {angle}: {exc}")
                                continue
                        for template in gallery:
                            current = score(candidate, template)
                            dbg(f"rotation {angle:>4} deg vs {template.name}: score {current}")
                            if current > best_score:
                                best_score, best_angle = current, angle
                            if current >= args.threshold:
                                break
                        if best_score >= args.threshold:
                            break

                    print(
                        f"MFS100: score {best_score} at {best_angle} degrees "
                        f"(threshold {args.threshold})"
                    )
                    if best_score >= args.threshold:
                        return 0
            except AuthError as exc:
                print(f"MFS100: {exc}", file=sys.stderr)
                if args.from_file:
                    break
        return 1


def _write_image_exclusive(image: Image.Image, output: str) -> None:
    path = Path(output)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            image.save(handle, format="JPEG", quality=95, dpi=(500, 500))
    except FileExistsError as exc:
        raise AuthError("output file already exists; choose a new filename") from exc
    except OSError as exc:
        raise AuthError(f"cannot write image: {exc}") from exc


def cmd_grab(args) -> int:
    with scanner_lock():
        raw = read_stream(args.from_file)
        best, frame_count = best_image(raw, args.skip)
        if best is None:
            raise AuthError(f"no usable image in {frame_count} frames")
        _, image, foreground, coverage = best
        _write_image_exclusive(image, args.output)
        period = ridge_period(image, foreground)
    detail = f", ridge period {period:.1f}px" if period else ""
    print(f"Saved {args.output}: {image.width}x{image.height}, finger area {coverage:.0%}{detail}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--user", help="Linux account whose root-owned templates will be used")
    parser.add_argument("--from-file", help=argparse.SUPPRESS)
    parser.add_argument("--skip", type=int, default=SKIP_FRAMES, choices=range(0, 8))
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD)
    parser.add_argument("--debug", action="store_true", help="print diagnostics on stderr")
    subparsers = parser.add_subparsers(dest="command", required=True)

    enroll = subparsers.add_parser("enroll", help="enrol fingerprint samples for a Linux account")
    enroll.add_argument("finger")
    enroll.add_argument("--captures", type=int, default=6, choices=range(2, 13))
    enroll.add_argument("--yes", action="store_true", help="replace existing enrolment without prompting")
    enroll.set_defaults(handler=cmd_enroll)

    verify = subparsers.add_parser("verify", help="verify a fingerprint")
    verify.add_argument("--finger", help="limit matching to one enrolled finger")
    verify.add_argument("--tries", type=int, default=1, choices=range(1, 4))
    verify.add_argument("--angles", type=_parse_angles, default=[0, 180, -30, 30, 90, -90])
    verify.add_argument("--debug", action="store_true", default=argparse.SUPPRESS,
                        help="print diagnostics on stderr")
    verify.set_defaults(handler=cmd_verify)

    calibrate = subparsers.add_parser("calibrate", help="show genuine-match score distribution")
    calibrate.add_argument("finger")
    calibrate.set_defaults(handler=cmd_calibrate)

    grab = subparsers.add_parser("grab", help="save one processed image for diagnostics")
    grab.add_argument("output")
    grab.set_defaults(handler=cmd_grab)
    return parser


def _terminate(_signum, _frame) -> None:
    # Raise so that `finally` blocks run and the scanner is told to stop.
    raise KeyboardInterrupt


def main(argv: Optional[list[str]] = None) -> int:
    global DEBUG
    parser = build_parser()
    args = parser.parse_args(argv)
    DEBUG = bool(getattr(args, "debug", False))
    signal.signal(signal.SIGTERM, _terminate)
    dbg(f"command={args.command} user={args.user} threshold={args.threshold}")
    if not 1 <= args.threshold <= 100000:
        parser.error("--threshold must be between 1 and 100000")
    if args.command in {"enroll", "verify", "calibrate"} and not args.user:
        parser.error("--user is required for enrolment, verification and calibration")
    if args.command == "grab" and args.user:
        parser.error("--user is not used with grab")
    try:
        return int(args.handler(args))
    except AuthError as exc:
        print(f"mfs_auth: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"mfs_auth: system error: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("mfs_auth: interrupted or input closed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
