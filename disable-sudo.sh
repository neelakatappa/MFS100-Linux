#!/bin/sh
# Remove only the MFS100-managed block from sudo PAM; preserve other edits.
set -eu
if [ "$(id -u)" -ne 0 ]; then
    echo "Run with: sudo ./disable-sudo.sh" >&2
    exit 1
fi
PAM_FILE=/etc/pam.d/sudo
BEGIN='# BEGIN MFS100 sudo fingerprint authentication'
END='# END MFS100 sudo fingerprint authentication'
[ -f "$PAM_FILE" ] && [ ! -L "$PAM_FILE" ] || { echo "Missing or unsafe $PAM_FILE." >&2; exit 1; }

BEGIN_COUNT=$(grep -Fc "$BEGIN" "$PAM_FILE" || true)
END_COUNT=$(grep -Fc "$END" "$PAM_FILE" || true)
if [ "$BEGIN_COUNT" -eq 0 ] && [ "$END_COUNT" -eq 0 ]; then
    echo "No MFS100 sudo block found; nothing to do."
    exit 0
fi
[ "$BEGIN_COUNT" -eq 1 ] && [ "$END_COUNT" -eq 1 ] || {
    echo "Incomplete or duplicate MFS100 markers; refusing to alter PAM." >&2
    exit 1
}
TMP=$(mktemp /etc/pam.d/.sudo.mfs100-remove.XXXXXX)
trap 'rm -f "$TMP"' EXIT HUP INT TERM
awk -v begin="$BEGIN" -v end="$END" '
  $0 == begin { if (inside) bad=1; inside=1; starts++; next }
  $0 == end { if (!inside) bad=1; inside=0; ends++; next }
  !inside { print }
  END { if (inside || bad || starts != 1 || ends != 1) exit 42 }
' "$PAM_FILE" > "$TMP" || {
    echo "Could not safely remove MFS100 block; original was not changed." >&2
    exit 1
}
STAMP=$(date +%Y%m%d-%H%M%S)-$$
BACKUP_DIR=/var/backups/mfs100-pam/sudo-disable-$STAMP
install -d -o root -g root -m 0700 "$BACKUP_DIR"
cp -p "$PAM_FILE" "$BACKUP_DIR/sudo-before-disable.pam"
chown root:root "$TMP"
chmod 0644 "$TMP"
mv -f "$TMP" "$PAM_FILE"
trap - EXIT HUP INT TERM
rm -f /var/lib/mfs-auth/last-sudo-backup
echo "MFS100 sudo block removed. Other sudo PAM rules were preserved."
echo "Pre-removal backup: $BACKUP_DIR/sudo-before-disable.pam"
