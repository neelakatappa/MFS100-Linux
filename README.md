# MFS100 Linux PAM integration

Simple project to use the MFS100 with Linux for login authentication.
Created using Claude and ChatGPT. Created and tested on CachyOS (Arch-based,
kernel 7.3.7-2-cachyos) with KDE Plasma 6.8.3.

This is an unofficial community project, not affiliated with or endorsed by
Mantra Softech.

**Release:** 0.4.3

A Linux integration for the **Mantra MFS100 optical fingerprint scanner** using
USB capture, NIST NBIS minutiae extraction/matching, a root-owned systemd
verification broker, and PAM helpers.

The project currently targets **Arch Linux + KDE Plasma 6.8.x**. The KDE
fingerprint path has been reported working on Plasma 6.8.3. The optional `sudo`
PAM setup is supplied as a separate opt-in step and must be tested locally.

## Features

- Direct MFS100 USB capture through PyUSB/libusb.
- Raw-frame reconstruction, fingerprint image normalisation and quality checks.
- NBIS `mindtct` minutiae extraction and `bozorth3` matching.
- Per-Linux-user templates under `/var/lib/mfs-auth/<uid>/`.
- Root-owned template database with UID/username binding.
- Root-owned, socket-activated systemd verifier. KDE requests are bound to
  the peer UID; sudo requests require a root peer and `PAM_USER == PAM_RUSER`.
  Clients cannot choose a database path, executable or arbitrary command.
- Linux `SO_PEERCRED` enforces the distinct KDE and sudo caller-identity rules.
- Dedicated KDE `kde-fingerprint` PAM integration; the regular `kde` password
  service remains separate.
- Optional terminal `sudo` fingerprint authentication with normal
  `system-auth` password fallback and a `pam_faillock` pre-check.
- Migration from the original `~/.local/share/mfs-auth/<finger>/` template
  layout. Migration copies only `.xyt` files and leaves source files intact.

## Repository layout

```text
mfs100-linux/
├── mfs_auth.py                 # USB capture, image processing, NBIS matching
├── mfs100-pam-auth             # PAM client (desktop UID for KDE; root for sudo)
├── mfs100-authd.py             # root systemd socket broker
├── migrate-templates.py        # safe legacy-template migration
├── install.sh                  # install/update broker + KDE fingerprint PAM
├── enable-sudo.sh              # optional Arch sudo PAM integration
├── disable-sudo.sh             # remove only the optional sudo PAM block
├── validate-sudo-system-auth.awk # validate included auth providers
├── validate-sudo-service.awk     # reject post-include auth rules
├── uninstall.sh                # restore prior KDE PAM/files
├── systemd/
│   ├── mfs100-auth.socket
│   └── mfs100-auth.service
├── pam/
│   ├── kde-fingerprint.conf
│   └── sudo-auth-block.conf
├── tests/
│   └── fixtures/
├── .github/workflows/tests.yml
├── CHANGELOG.md
├── REFERENCES.md
└── SECURITY-NOTES.md
```

## Requirements

- Linux with systemd and Linux-PAM.
- Arch Linux is the maintained target for the supplied installers/PAM snippets.
- Mantra MFS100 USB fingerprint scanner (VID `2c0f`, PID `1005`).
- Python 3, NumPy, Pillow and PyUSB (`usb` Python module).
- libusb and working USB access for the root broker.
- NIST NBIS utilities `mindtct` and `bozorth3` available in `PATH`.
  On Arch, `nbis` may need to be installed from the AUR.
- The Arch `pam_faillock` module and `/usr/bin/faillock` for the optional sudo
  integration.

On Arch, the Python/USB dependencies are available from the official
repositories:

```sh
sudo pacman -S python-numpy python-pillow python-pyusb libusb
```

Install NBIS separately (the `nbis` package is available through the AUR on
Arch). The package does not bundle NBIS, libusb, Python wheels or firmware.

## Installation / update

Extract the ZIP or clone the repository, then run from its directory:

```sh
sudo ./install.sh
```

The installer:

1. Requires the vendor KDE fingerprint PAM file at
   `/usr/lib/pam.d/kde-fingerprint`.
2. Creates or updates `/etc/pam.d/kde-fingerprint`, replacing exactly one
   vendor `pam_fprintd.so` entry or a previously installed MFS100 helper entry.
3. Leaves `/etc/pam.d/kde` (the regular password authenticator) untouched.
4. Installs root-owned code under `/usr/local/lib/mfs-auth/`.
5. Stops old socket activation while updating, then installs/enables the new
   systemd socket so the updated daemon starts on the next PAM request.
6. Creates a root-only backup under `/var/backups/mfs100-pam/`.
7. Preserves `/var/lib/mfs-auth/` and existing enrolled templates.

It refuses to change the PAM file if it cannot identify exactly one supported
fingerprint line. Keep a recovery shell open while changing PAM configuration.

### Enrolment and migration

For a new user, enrol as root:

```sh
sudo /usr/local/lib/mfs-auth/mfs_auth.py --user "$USER" enroll right-index
```

For an existing installation that stored templates under the user's home
directory, migrate once:

```sh
sudo /usr/local/lib/mfs-auth/migrate-templates.py "$USER"
```

Do **not** run the migrator again if `/var/lib/mfs-auth/<uid>/` already exists.
It refuses to merge or overwrite an existing destination. The old home-directory
files are not deleted.

### Enable KDE fingerprint authentication

Run as the desktop user:

```sh
kwriteconfig6 --file kscreenlockerrc \
  --group Authenticators --key Fingerprint true
```

The dedicated PAM service is `/etc/pam.d/kde-fingerprint`. The normal password
service `/etc/pam.d/kde` remains independent. The installed fingerprint PAM
stack preserves the Arch vendor checks and calls the unprivileged MFS100 client.

Test the client without `sudo`:

```sh
env PAM_USER="$USER" PAM_SERVICE=kde-fingerprint PAM_TYPE=auth \
  /usr/local/lib/mfs-auth/mfs100-pam-auth
```

In Fish, check the result using `set rc $status; echo $rc`. Exit status `0`
means that the broker accepted the fingerprint. Nonzero means no match, a
scanner/broker error or a timeout.

Check the broker:

```sh
systemctl status mfs100-auth.socket mfs100-auth.service
journalctl -u mfs100-auth.service -b --no-pager
journalctl -b | grep -Ei 'pam_exec|mfs100|kscreenlocker'
```

## Optional: enable fingerprint authentication for `sudo`

This is deliberately separate from `install.sh`. KDE should remain working if
you do not enable sudo fingerprint authentication.

For upgrades from v0.4.0/v0.4.1, the managed sudo PAM rule is automatically
updated to add `seteuid`; the helper and enable script must both be updated
before running `enable-sudo.sh` again. The updater backs up `/etc/pam.d/sudo`
and only changes the exact known legacy MFS100 line.

The supplied script is for the Arch PAM layout where `/etc/pam.d/sudo` includes
`system-auth`, and `system-auth` has the standard `pam_faillock` `preauth`,
`authfail` and `authsucc` stages. Run:

```sh
sudo /usr/local/lib/mfs-auth/enable-sudo.sh
```

The script validates the stack before editing. It accepts the standard Arch
`pam_faillock` stages and reviewed modules (including the terminal
`pam_deny.so` rule), and rejects custom tally directories, unreviewed auth
providers, or a `sufficient`/`required` `pam_permit.so` rule. It also rejects any auth
rule after the `system-auth` include, because fingerprint success would skip
those later rules. If your local stack differs, it refuses to modify PAM
rather than guessing. It inserts this
managed block immediately before the `system-auth` auth include:

```pam
# BEGIN MFS100 sudo fingerprint authentication
auth requisite pam_faillock.so preauth
auth required pam_env.so
auth sufficient pam_exec.so quiet type=auth seteuid /usr/local/lib/mfs-auth/mfs100-pam-auth
# END MFS100 sudo fingerprint authentication
```

Behavior:

- The faillock pre-check runs before fingerprint verification. A locked account
  is not allowed to bypass the lockout using a fingerprint.
- A successful fingerprint lets the sudo authentication stack succeed.
- The root broker resets the user's default faillock tally after a successful
  sudo fingerprint match. The PAM pre-check and broker reset must use the same
  default `/run/faillock` tally location.
- If fingerprint verification fails or the scanner is unavailable, PAM
  continues into the original `system-auth` password stack.
- `account` and `session` rules in `/etc/pam.d/sudo` are not changed.
- The sudo PAM rule uses `pam_exec.so seteuid`. By default, `pam_exec` runs the
  child with the caller's real UID; `seteuid` makes it run with the PAM
  application's effective UID. For setuid-root sudo, the client therefore
  requires effective UID 0 and requires its real UID to be either the invoking
  account's UID or 0 (for PAM implementations that normalize both IDs). It
  also requires `PAM_USER == PAM_RUSER`; sudo's `pam_ruser` option is enabled by
  default. The broker accepts sudo requests only from a kernel-identified
  UID-0 peer, then resolves `PAM_USER` to a regular local account. KDE requests
  use the separate rule that binds the requested account to the peer UID.
  See `pam_exec(8)` and `sudoers(5)`.

Force a new sudo authentication instead of using an existing sudo timestamp:

```sh
sudo -k
sudo -v
```

If the scanner matches, `sudo -v` should return without asking for the password.
If it does not match or the broker is unavailable, sudo should prompt using the
unchanged password stack. Later sudo commands may reuse sudo's normal timestamp
and therefore may not trigger another scan until the timestamp expires or is
invalidated with `sudo -k`.

Disable only the sudo fingerprint integration:

```sh
sudo /usr/local/lib/mfs-auth/disable-sudo.sh
```

This removes only the marked MFS100 block and leaves all other sudo PAM edits
intact. A pre-removal backup is saved in `/var/backups/mfs100-pam/`.

### Sudo compatibility notes

- The helper requires `PAM_USER` and `PAM_RUSER` to be identical for sudo,
  requires effective UID 0, and requires the real UID to match the invoking
  account (or be 0 on PAM implementations that normalize both IDs). Sudo configurations using
  `rootpw`, `targetpw` or `runaspw`, or disabling sudo's `pam_ruser` option, are
  not supported; the helper fails closed and password fallback remains.
  This is designed for a normal local user invoking sudo, not for switching
  the authentication identity to root or another target account.
- The broker trusts a root peer to request fingerprint verification for the
  account supplied by the PAM helper. This is safe only under the normal Linux
  trust model that root is fully privileged; a malicious root process is
  outside the threat model. Non-root KDE clients remain bound to their own
  peer UID and cannot choose another account.
- The sudo code path requires `pam_exec.so seteuid`, so its Unix socket
  connection is made with effective UID 0. The helper also binds its real UID
  to the invoking account when that UID is retained by PAM. If the effective
  UID is not root, it deliberately fails closed and password authentication
  remains available.
- The optional installer rejects custom `pam_faillock` `dir=` or `conf=` PAM
  arguments and a custom `dir=` in `/etc/security/faillock.conf`, because the
  broker's tally reset must target the same default tally directory.
- If your `system-auth` includes other authentication providers (for example,
  custom MFA modules), the installer refuses to bypass them. Review the stack
  manually rather than removing that protection. Users whose authentication
  depends on a separate smart-card, fingerprint, hardware-token or
  systemd-homed credential path should not enable this integration without a
  stack-specific review.
- The PAM helper is synchronous. The scanner/broker timeout is bounded; a
  failed attempt falls through to the password prompt after the helper returns.
- The fingerprint match is local authentication; it does not create a passkey
  and is not a FIDO2/WebAuthn authenticator.

## Debugging

Run the verifier by hand with `--debug` to see scanner, frame, minutiae and
score diagnostics on stderr:

```sh
sudo python3 /usr/local/lib/mfs-auth/mfs_auth.py --debug --user "$USER" verify
```

The broker logs each verification score to the journal:
`journalctl -t mfs100-authd -b`.

Enrolment accepts a finger when every capture matches at least one other
capture at the threshold, so deliberately varied placements are allowed.

## Backup and restore

Create a separate backup of the installed code, PAM configuration, systemd
units and templates before major changes. An example command is included in
[`docs/BACKUP.md`](docs/BACKUP.md).

To remove the KDE broker integration and restore the previous KDE fingerprint
PAM file captured by the installer:

```sh
sudo ./uninstall.sh
```

The uninstaller also removes the optional marked sudo block if it is enabled.
It preserves `/var/lib/mfs-auth` because biometric templates should not be
silently deleted. Remove that database manually only when intentionally
retiring the enrolments.

## Security model and limitations

Read [`SECURITY-NOTES.md`](SECURITY-NOTES.md) before relying on this for
security-sensitive use.

- The MFS100 sensor is optical. This implementation has no liveness or
  presentation-attack detection.
- The inherited Bozorth3 threshold (`40`) is not a measured false-acceptance
  rate. Collect genuine and impostor samples and calibrate conservatively.
- A fingerprint template is sensitive biometric data. Backups should be
  encrypted and access restricted.
- Keep password/PIN fallback enabled. Test it after every PAM change.
- Do not use this as the only way to access the machine.
- Do not place the Python verifier or broker in user-writable paths and do not
  set either Python script setuid.

## Tests

Run the automated tests from the repository root:

```sh
python -m unittest discover -s tests -v
python -m py_compile mfs_auth.py mfs100-authd.py migrate-templates.py mfs100-pam-auth
sh -n install.sh enable-sudo.sh disable-sudo.sh uninstall.sh
awk -f validate-sudo-system-auth.awk tests/fixtures/system-auth.arch
awk -f validate-sudo-service.awk tests/fixtures/sudo.pam
```

The tests mock USB/NBIS and privileged operations; the sudo validator is also
tested against an Arch-style `system-auth` fixture. They do not replace a test
with a physical scanner, the actual systemd service or a live PAM session.
