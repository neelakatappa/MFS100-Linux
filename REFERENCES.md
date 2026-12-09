# Technical references

- Linux-PAM `pam_exec(8)`: <https://man.archlinux.org/man/pam_exec.8>
  - By default the helper runs with the caller's real UID; `seteuid` makes it
    run with the PAM application's effective UID. The sudo rule uses this to
    run the helper with sudo's effective root identity.
- Sudo `sudoers(5)`: <https://man.archlinux.org/man/sudoers.5.en>
  - Documents `pam_ruser`, which is enabled by default and sets `PAM_RUSER` to the invoking user.
- Linux-PAM `pam_faillock(8)`: <https://man.archlinux.org/man/pam_faillock.8>
  - Documents `preauth`, `authfail`, and `authsucc` stages.
- `faillock(8)`: <https://man.archlinux.org/man/faillock.8>
  - Used to reset the caller tally after a successful sudo fingerprint match.
- Linux `unix(7)`: <https://man7.org/linux/man-pages/man7/unix.7.html>
  - Documents `SO_PEERCRED` credentials for connected Unix sockets.
- Arch Linux PAM documentation: <https://wiki.archlinux.org/title/PAM>
- Arch Linux security / faillock documentation:
  <https://wiki.archlinux.org/title/Security#Lock_out_user_after_three_failed_login_attempts>

These references explain the PAM and kernel interfaces. The MFS100 USB
protocol constants in `mfs_auth.py` come from the original USB capture
identified in the source comments, not from an official Mantra Linux SDK.
