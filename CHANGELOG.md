# Changelog

## 0.4.3

- `verify`: an angle with too few minutiae is skipped instead of aborting the
  whole verification (affected the broker's `0,180` search).
- `enroll`: each capture must match at least one other capture, rather than
  every pair passing the threshold.
- Global `--debug` flag (also accepted after `verify`): frame, minutiae and
  score diagnostics on stderr.
- Verifier now handles SIGTERM so the scanner is stopped on broker timeout.
- Broker logs the verifier's score line to syslog and waits 1 s after SIGTERM.
- Installer keeps `first-install-backup`; uninstall restores the original
  files even after several updates.
- `Pillow>=9.1` (needed for `Image.Resampling`); scripts made executable.

## 0.4.2

- Fix sudo PAM helper privilege handling: add `seteuid` to `pam_exec` so the
  client connects to the broker with effective UID 0.
- Bind the sudo helper's real UID to the invoking account (or UID 0 on PAM
  implementations which normalize both IDs), and continue requiring
  `PAM_USER == PAM_RUSER`.
- Upgrade an existing 0.4.1 managed sudo PAM block in place instead of
  incorrectly reporting it as already enabled.
- Update README, security notes, PAM example and tests for the corrected
  `pam_exec` credential semantics.


## 0.4.1

- Fix the sudo UID-0 rejection seen in live broker logs: sudo PAM requests
  arrive from a root peer on the tested Arch setup, while KDE requests arrive
  from the desktop user's peer UID.
- Require the sudo PAM client to run with real/effective UID 0 and require
  `PAM_USER == PAM_RUSER`; non-root clients cannot use the sudo path.
- Keep KDE authentication bound to the kernel `SO_PEERCRED` UID, preventing
  one desktop account from requesting another account's templates.
- Extend the fixed broker protocol to `VERIFY <service> <username>` and add
  tests for root-only sudo peer access, user binding and faillock reset.

## 0.4.0

- Add optional Arch `sudo` fingerprint authentication using the existing broker.
- Add fail-closed validators for both `system-auth` and the top-level sudo PAM
  service; reject post-include auth rules that a `sufficient` match would skip.
- Test standard Arch faillock stacks, terminal `pam_deny.so`, safe controls for
  `pam_permit.so`/`pam_env.so`, and unsupported modules.
- Reset the default faillock tally only after a successful sudo fingerprint
  verification.
- Keep the working KDE `kde-fingerprint` integration separate from sudo.

## 0.3.0

- Align the installer with KDE Plasma's dedicated `kde-fingerprint` PAM service.
- Keep the regular `kde` password PAM stack untouched.
- Add optional Arch Linux `sudo` fingerprint authentication.
- Add a faillock pre-authentication gate and reset the default tally only after
  successful `sudo` fingerprint verification.
- Extend the fixed broker protocol to the explicit services `kde`,
  `kde-fingerprint` and `sudo`.
- Add separate enable/disable scripts for the optional sudo PAM block.
- Expand automated tests for service binding and sudo lockout handling.
