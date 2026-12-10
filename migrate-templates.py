#!/usr/bin/python3 -I
"""Safely copy old per-user MFS100 .xyt templates into the root-owned DB."""
from __future__ import annotations
import json
import os
import pwd
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path

DB_ROOT = Path('/var/lib/mfs-auth')
FINGER_RE = re.compile(r'\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}\Z')
TEMPLATE_RE = re.compile(r'\A[0-9]{2}\.xyt\Z')
# mindtct emits these diagnostic sidecars alongside each .xyt template.
# They are intentionally not copied into the production authentication DB.
AUXILIARY_RE = re.compile(r'\A[0-9]{2}\.(?:brw|dm|hcm|lcm|lfm|min|qm|jpg)\Z', re.IGNORECASE)
MAX_TEMPLATE_BYTES = 1024 * 1024


def fail(msg: str) -> "NoReturn":
    print(f'mfs100 migration: {msg}', file=sys.stderr)
    raise SystemExit(1)


def is_auxiliary_artifact_name(name: str) -> bool:
    """Return True only for known mindtct sidecars from a two-digit capture."""
    return AUXILIARY_RE.fullmatch(name) is not None


def require_real_dir(path: Path, label: str) -> os.stat_result:
    try:
        st = path.lstat()
    except OSError as exc:
        fail(f'cannot inspect {label} {path}: {exc}')
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        fail(f'{label} must be a real directory, not a symlink: {path}')
    return st


def main() -> int:
    if os.geteuid() != 0:
        fail('run with sudo')
    if len(sys.argv) != 2 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', sys.argv[1]):
        fail('usage: sudo migrate-templates.py LINUX_USERNAME')
    try:
        account = pwd.getpwnam(sys.argv[1])
    except KeyError:
        fail('Linux account does not exist')
    if account.pw_uid == 0:
        fail('root enrolment is disabled')

    home = Path(account.pw_dir)
    require_real_dir(home, 'home directory')
    local = home / '.local'
    share = local / 'share'
    source = share / 'mfs-auth'
    for path, label in ((local, '.local directory'), (share, 'share directory'), (source, 'old fingerprint database')):
        require_real_dir(path, label)

    root_st = require_real_dir(DB_ROOT, 'new database root')
    if root_st.st_uid != 0 or stat.S_IMODE(root_st.st_mode) & 0o077:
        fail('/var/lib/mfs-auth must be root-owned mode 0700')
    target = DB_ROOT / str(account.pw_uid)
    if target.exists() or target.is_symlink():
        fail(f'destination already exists: {target}; refusing to merge or overwrite')

    stage_name = tempfile.mkdtemp(prefix=f'.{account.pw_uid}.migrate-', dir=DB_ROOT)
    stage = Path(stage_name)
    os.chmod(stage, 0o700)
    total = 0
    try:
        marker = json.dumps({'uid': account.pw_uid, 'username': account.pw_name}, separators=(',', ':')).encode('utf-8')
        marker_path = stage / '.account'
        fd = os.open(marker_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'wb') as out:
            out.write(marker)
            out.flush()
            os.fsync(out.fileno())

        with os.scandir(source) as iterator:
            finger_entries = sorted(iterator, key=lambda entry: entry.name)
        for finger_entry in finger_entries:
            if not FINGER_RE.fullmatch(finger_entry.name):
                fail(f'unexpected item in old database: {finger_entry.name!r}')
            if not finger_entry.is_dir(follow_symlinks=False):
                fail(f'finger entry is not a real directory: {finger_entry.name}')
            finger_src = source / finger_entry.name
            require_real_dir(finger_src, 'finger directory')
            finger_dst = stage / finger_entry.name
            finger_dst.mkdir(mode=0o700)
            copied = 0
            with os.scandir(finger_src) as iterator:
                files = sorted(iterator, key=lambda entry: entry.name)
            for entry in files:
                if is_auxiliary_artifact_name(entry.name):
                    # The original capture code invokes mindtct for every JPEG.
                    # NBIS creates .brw/.dm/.hcm/.lcm/.lfm/.min/.qm sidecars,
                    # plus the source .jpg. They are not used by bozorth3; only
                    # the matching .xyt files are migrated. Validate sidecars
                    # as ordinary files owned by this account (or root) before
                    # ignoring them.
                    sidecar_st = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(sidecar_st.st_mode):
                        fail(f'non-regular NBIS sidecar in {finger_entry.name}: {entry.name!r}')
                    if sidecar_st.st_uid not in (account.pw_uid, 0):
                        fail(f'NBIS sidecar has unexpected owner: {finger_src / entry.name}')
                    continue
                if not TEMPLATE_RE.fullmatch(entry.name):
                    fail(f'unexpected file in {finger_entry.name}: {entry.name!r}')
                src_path = finger_src / entry.name
                src_st = src_path.lstat()
                if not stat.S_ISREG(src_st.st_mode) or src_st.st_size <= 0 or src_st.st_size > MAX_TEMPLATE_BYTES:
                    fail(f'invalid template file: {src_path}')
                if src_st.st_uid not in (account.pw_uid, 0):
                    fail(f'template has unexpected owner: {src_path}')
                src_fd = os.open(src_path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
                dst_path = finger_dst / entry.name
                dst_fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
                with os.fdopen(src_fd, 'rb') as inp, os.fdopen(dst_fd, 'wb') as out:
                    opened_st = os.fstat(inp.fileno())
                    if not stat.S_ISREG(opened_st.st_mode) or opened_st.st_uid not in (account.pw_uid, 0):
                        fail(f'template changed while being opened: {src_path}')
                    shutil.copyfileobj(inp, out, length=65536)
                    out.flush()
                    os.fsync(out.fileno())
                os.chmod(dst_path, 0o600)
                copied += 1
                total += 1
            if copied < 2:
                fail(f'{finger_entry.name} has fewer than two .xyt templates; re-enrol it instead')
        if total == 0:
            fail('no .xyt templates found')
        os.rename(stage, target)
        print(f'Migrated {total} templates for {account.pw_name} (UID {account.pw_uid}) to {target}')
        print('Original files were left untouched.')
        return 0
    except BaseException:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)
        raise


if __name__ == '__main__':
    raise SystemExit(main())
