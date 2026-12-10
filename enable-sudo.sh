#!/bin/sh
# Enable MFS100 fingerprint authentication for Arch-style sudo PAM service.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with: sudo ./enable-sudo.sh" >&2
    exit 1
fi

PAM_FILE=/etc/pam.d/sudo
SYSTEM_AUTH=/etc/pam.d/system-auth
CLIENT=/usr/local/lib/mfs-auth/mfs100-pam-auth
FAILLOCK=/usr/bin/faillock
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SYSTEM_AUTH_CHECK=$SCRIPT_DIR/validate-sudo-system-auth.awk
SUDO_SERVICE_CHECK=$SCRIPT_DIR/validate-sudo-service.awk
BEGIN='# BEGIN MFS100 sudo fingerprint authentication'
END='# END MFS100 sudo fingerprint authentication'

[ -f "$PAM_FILE" ] && [ ! -L "$PAM_FILE" ] || {
    echo "Missing, non-regular or symlinked $PAM_FILE; refusing." >&2
    exit 1
}
[ -f "$SYSTEM_AUTH" ] && [ ! -L "$SYSTEM_AUTH" ] || {
    echo "Missing, non-regular or symlinked $SYSTEM_AUTH; refusing." >&2
    exit 1
}
[ -x "$CLIENT" ] || { echo "Install the MFS100 broker package first: $CLIENT" >&2; exit 1; }
[ -x "$FAILLOCK" ] || { echo "$FAILLOCK is required for lockout-safe sudo fingerprint auth." >&2; exit 1; }

# Require the reviewed Arch-style faillock stack and a narrow set of known
# auth providers. The sufficient fingerprint module skips system-auth on a
# match, so unknown MFA/access modules must never be silently bypassed.
[ -f "$SYSTEM_AUTH_CHECK" ] && [ ! -L "$SYSTEM_AUTH_CHECK" ] || {
    echo "Missing validator: $SYSTEM_AUTH_CHECK" >&2
    exit 1
}
awk -f "$SYSTEM_AUTH_CHECK" "$SYSTEM_AUTH" || {
    echo "No PAM file was changed. This system-auth stack is not in the supported safe subset." >&2
    exit 1
}
[ -f "$SUDO_SERVICE_CHECK" ] && [ ! -L "$SUDO_SERVICE_CHECK" ] || {
    echo "Missing validator: $SUDO_SERVICE_CHECK" >&2
    exit 1
}
awk -f "$SUDO_SERVICE_CHECK" "$PAM_FILE" || {
    echo "No PAM file was changed. Review auth rules in $PAM_FILE; rules after system-auth cannot be skipped." >&2
    exit 1
}

if [ -f /etc/security/faillock.conf ] && grep -Eq '^[[:space:]]*dir[[:space:]]*=' /etc/security/faillock.conf; then
    echo "/etc/security/faillock.conf uses a custom tally directory; broker reset is not configured for it." >&2
    echo "No PAM file was changed. Keep the existing password stack until the service sandbox is adapted." >&2
    exit 1
fi

# The dedicated AWK validator above covers every auth provider and its
# relevant control flag; do not duplicate a looser parser here.

if grep -Fq "$BEGIN" "$PAM_FILE" || grep -Fq "$END" "$PAM_FILE"; then
    BEGIN_COUNT=$(grep -Fc "$BEGIN" "$PAM_FILE" || true)
    END_COUNT=$(grep -Fc "$END" "$PAM_FILE" || true)
    LEGACY_LINE="auth sufficient pam_exec.so quiet type=auth $CLIENT"
    CURRENT_LINE="auth sufficient pam_exec.so quiet type=auth seteuid $CLIENT"
    LEGACY_COUNT=$(awk -v b="$BEGIN" -v e="$END" -v line="$LEGACY_LINE" \
      '$0==b {inside=1; next} $0==e {inside=0; next} inside && $0==line {n++} END {print n+0}' "$PAM_FILE")
    CURRENT_COUNT=$(awk -v b="$BEGIN" -v e="$END" -v line="$CURRENT_LINE" \
      '$0==b {inside=1; next} $0==e {inside=0; next} inside && $0==line {n++} END {print n+0}' "$PAM_FILE")
    if [ "$BEGIN_COUNT" -ne 1 ] || [ "$END_COUNT" -ne 1 ]; then
        echo "Partial or duplicated MFS100 block found in $PAM_FILE; refusing." >&2
        exit 1
    fi
    if [ "$CURRENT_COUNT" -eq 1 ] && [ "$LEGACY_COUNT" -eq 0 ]; then
        echo "MFS100 sudo fingerprint authentication is already enabled (seteuid present)."
        exit 0
    fi
    if [ "$LEGACY_COUNT" -eq 1 ] && [ "$CURRENT_COUNT" -eq 0 ]; then
        TMP=$(mktemp /etc/pam.d/.sudo.mfs100.XXXXXX)
        trap 'rm -f "$TMP"' EXIT HUP INT TERM
        awk -v b="$BEGIN" -v e="$END" -v old="$LEGACY_LINE" -v new="$CURRENT_LINE" \
          '$0==b {inside=1; print; next} $0==e {inside=0; print; next} inside && $0==old {$0=new; changed++} {print} END {if (changed!=1) exit 42}' \
          "$PAM_FILE" > "$TMP" || {
            echo "Could not safely upgrade the existing MFS100 block; original was not changed." >&2
            exit 1
          }
        STAMP=$(date +%Y%m%d-%H%M%S)-$$
        BACKUP_DIR=/var/backups/mfs100-pam/sudo-upgrade-$STAMP
        install -d -o root -g root -m 0700 "$BACKUP_DIR"
        cp -p "$PAM_FILE" "$BACKUP_DIR/sudo.pam"
        chown root:root "$TMP"
        chmod 0644 "$TMP"
        mv -f "$TMP" "$PAM_FILE"
        trap - EXIT HUP INT TERM
        echo "Updated existing MFS100 sudo rule to use pam_exec seteuid."
        echo "Backup: $BACKUP_DIR/sudo.pam"
        exit 0
    fi
    echo "Existing MFS100 block is not the known legacy/current form; refusing." >&2
    exit 1
fi

INCLUDE_COUNT=$(awk '$1 == "auth" && ($2 == "include" || $2 == "substack") && $3 == "system-auth" { n++ } END { print n+0 }' "$PAM_FILE")
[ "$INCLUDE_COUNT" -eq 1 ] || {
    echo "Expected exactly one 'auth include system-auth' (or substack) in $PAM_FILE; found $INCLUDE_COUNT." >&2
    echo "No PAM file was changed. Inspect: sudo cat $PAM_FILE" >&2
    exit 1
}

TMP=$(mktemp /etc/pam.d/.sudo.mfs100.XXXXXX)
trap 'rm -f "$TMP"' EXIT HUP INT TERM
awk -v begin="$BEGIN" -v end="$END" -v client="$CLIENT" '
  $1 == "auth" && ($2 == "include" || $2 == "substack") && $3 == "system-auth" {
    count++
    if (count == 1) {
      print begin
      # Keep a lockout check in front of the sufficient biometric module.
      # It is intentionally repeated by system-auth on password fallback.
      print "auth requisite pam_faillock.so preauth"
      print "auth required pam_env.so"
      print "auth sufficient pam_exec.so quiet type=auth seteuid " client
      print end
    }
  }
  { print }
  END { if (count != 1) exit 42 }
' "$PAM_FILE" > "$TMP" || {
    echo "Could not safely construct sudo PAM file; original was not changed." >&2
    exit 1
}

STAMP=$(date +%Y%m%d-%H%M%S)-$$
BACKUP_DIR=/var/backups/mfs100-pam/sudo-$STAMP
install -d -o root -g root -m 0700 "$BACKUP_DIR"
cp -p "$PAM_FILE" "$BACKUP_DIR/sudo.pam"
chown root:root "$TMP"
chmod 0644 "$TMP"
mv -f "$TMP" "$PAM_FILE"
trap - EXIT HUP INT TERM

install -d -o root -g root -m 0700 /var/lib/mfs-auth
printf '%s\n' "$BACKUP_DIR" > /var/lib/mfs-auth/last-sudo-backup
chown root:root /var/lib/mfs-auth/last-sudo-backup
chmod 0600 /var/lib/mfs-auth/last-sudo-backup

echo "MFS100 fingerprint authentication enabled for sudo."
echo "Backup: $BACKUP_DIR/sudo.pam"
echo "Password fallback remains via system-auth."
echo "Test with: sudo -k; sudo -v"
