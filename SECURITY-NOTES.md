# Security notes

## Privilege separation

- For KDE, the PAM client runs as the desktop user and checks `PAM_USER`
  against its real UID. The broker independently binds the requested username
  to the kernel-reported `SO_PEERCRED` UID.
- For sudo, the `pam_exec.so` rule must include `seteuid`. The helper then
  runs with effective UID 0; its real UID must be the invoking account's UID
  or 0 on PAM implementations that normalize both IDs. The client also
  requires a regular account (`UID >= 1000`) and exact equality between
  `PAM_USER` and `PAM_RUSER`. Sudo's `pam_ruser`
  option is enabled by default; `rootpw`, `targetpw`, `runaspw` and custom PAM
  identity mappings are not supported.
- The client only accepts the fixed services `kde`, `kde-fingerprint` and
  `sudo`, and sends a fixed `VERIFY <service> <username>` request.
- The root-owned broker accepts a sudo request only from a kernel-identified
  UID-0 peer. It then resolves the requested account through the system passwd
  database. A non-root peer cannot request sudo verification or choose another
  KDE user's templates. Root is already fully privileged; a malicious root
  process is outside this broker's threat model.
- The broker invokes a fixed, root-owned verifier with fixed verification
  arguments. The client cannot choose a database path, executable or command.
- The systemd service is sandboxed. It needs access to the USB device and to
  `/run` for its scanner lock and default `pam_faillock` tally directory.
- The socket is world-connectable so unprivileged PAM workers can reach it.
  A client can request a scan only for its own kernel-reported UID. Local users
  can still cause scanner contention by repeatedly requesting their own scan.

## Template protection

- Templates are stored at `/var/lib/mfs-auth/<uid>/` and are root-owned.
- The `.account` marker binds a numeric UID to the account name, preventing
  silent reassignment if a UID is reused.
- Enrollment and migration reject unsafe names, paths, symlinks and unexpected
  ownership. The migrator copies `.xyt` only and ignores validated known NBIS
  sidecar outputs.
- Keep backups encrypted; fingerprints cannot be rotated like passwords.

## PAM behavior

- `kde` remains the regular password service. The dedicated `kde-fingerprint`
  service invokes MFS100 through PAM.
- `sudo` is an opt-in PAM path. Its installer checks for Arch's standard
  `pam_faillock` preauth/authfail/authsucc layout and refuses unknown auth
  providers rather than silently bypassing custom MFA. It also refuses auth
  rules after the `system-auth` include, which a successful `sufficient` result
  would skip. The validator permits `pam_deny.so` as a rejection module but only
  permits `pam_permit.so` with the `optional` control.
- Sudo fingerprint success resets the caller's default faillock tally through
  `/usr/bin/faillock`; the PAM preauth gate runs before the biometric helper.
  This assumes the default `/run/faillock` tally directory.
- KDE uses `pam_exec.so` without `seteuid` and runs the client as the desktop
  user. The sudo rule uses `pam_exec.so seteuid`, so the helper and its socket
  connection have effective UID 0 while its real UID remains bound to the
  invoking account where PAM preserves it.
- A failed scan, unavailable scanner or unavailable broker returns failure from
  the biometric module; the surrounding PAM stack retains password fallback.
- PAM helper calls are synchronous and bounded by client/broker timeouts.

## Limitations

- The MFS100 optical sensor has no liveness detection in this implementation.
- The Bozorth3 threshold of 40 is inherited from the original program and is
  not an established false-acceptance rate. It must be calibrated using local
  genuine and impostor samples.
- This is not FIDO2, CTAP2 or WebAuthn. It cannot act as a website passkey.
- Do not make the verifier or broker setuid. Keep them root-owned and
  non-writable by ordinary users.
- Keep a tested password/recovery path available before editing PAM.
- A spoofable optical sensor with `sudo` enabled means a successful spoof is
  root. Prefer lock-screen unlock only.
- Untested: a user-owned process may be able to start the sudo PAM stack
  (for example `sudo -n true`) while a finger is on the sensor for another
  reason and have that touch accepted.
- Failed fingerprint attempts do not count toward `pam_faillock`.
- The broker stops a verifier after 4.5 s, shorter than the 6 s capture
  limit. The verifier now stops the scanner on SIGTERM; check `dmesg` if the
  scanner stays busy after a timeout.

