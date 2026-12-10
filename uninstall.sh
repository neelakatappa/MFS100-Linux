#!/bin/sh
# Remove the MFS100 broker and restore files captured by install.sh.
set -eu
if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo." >&2
    exit 1
fi
BASE=/usr/local/lib/mfs-auth
FIRST_BACKUP_FILE=/var/lib/mfs-auth/first-install-backup
BACKUP_FILE=/var/lib/mfs-auth/last-install-backup
SYSTEMD_DIR=/etc/systemd/system
if [ -f "$FIRST_BACKUP_FILE" ]; then
    # Prefer the backup taken before the very first install: it holds the
    # original system files rather than an earlier MFS100 version.
    BACKUP_DIR=$(cat "$FIRST_BACKUP_FILE")
elif [ -f "$BACKUP_FILE" ]; then
    echo "Warning: no first-install record; restoring the most recent backup, which may be an earlier MFS100 version." >&2
    BACKUP_DIR=$(cat "$BACKUP_FILE")
else
    echo "No installation backup record found; refusing automatic PAM changes." >&2
    exit 1
fi
case "$BACKUP_DIR" in /var/backups/mfs100-pam/*) ;; *) echo "Invalid backup path." >&2; exit 1 ;; esac

# Remove an optional sudo block first, leaving the standard password stack.
if [ -x "$BASE/disable-sudo.sh" ] && grep -Fq 'BEGIN MFS100 sudo fingerprint authentication' /etc/pam.d/sudo 2>/dev/null; then
    "$BASE/disable-sudo.sh"
fi

systemctl disable --now mfs100-auth.socket >/dev/null 2>&1 || true
systemctl stop mfs100-auth.service >/dev/null 2>&1 || true

if [ -f "$BACKUP_DIR/kde-fingerprint.pam" ]; then
    install -o root -g root -m 0644 "$BACKUP_DIR/kde-fingerprint.pam" /etc/pam.d/kde-fingerprint
elif [ -f "$BACKUP_DIR/.kde-fingerprint-was-absent" ]; then
    rm -f /etc/pam.d/kde-fingerprint
else
    echo "No KDE fingerprint PAM backup marker found; refusing to guess." >&2
    exit 1
fi

restore_or_remove() {
    backup_name=$1
    target=$2
    mode=$3
    if [ -f "$BACKUP_DIR/$backup_name" ]; then
        install -o root -g root -m "$mode" "$BACKUP_DIR/$backup_name" "$target"
    else
        rm -f "$target"
    fi
}
restore_or_remove mfs-pam-verify /usr/local/bin/mfs-pam-verify 0755
restore_or_remove mfs_auth.py "$BASE/mfs_auth.py" 0755
restore_or_remove mfs100-pam-auth "$BASE/mfs100-pam-auth" 0755
restore_or_remove mfs100-authd.py "$BASE/mfs100-authd.py" 0755
restore_or_remove migrate-templates.py "$BASE/migrate-templates.py" 0755
restore_or_remove enable-sudo.sh "$BASE/enable-sudo.sh" 0755
restore_or_remove disable-sudo.sh "$BASE/disable-sudo.sh" 0755
restore_or_remove validate-sudo-system-auth.awk "$BASE/validate-sudo-system-auth.awk" 0644
restore_or_remove validate-sudo-service.awk "$BASE/validate-sudo-service.awk" 0644
restore_or_remove mfs100-auth.service "$SYSTEMD_DIR/mfs100-auth.service" 0644
restore_or_remove mfs100-auth.socket "$SYSTEMD_DIR/mfs100-auth.socket" 0644
systemctl daemon-reload
rm -f "$BACKUP_FILE" "$FIRST_BACKUP_FILE"
echo "MFS100 PAM integration removed; previous KDE fingerprint PAM file restored."
echo "The regular /etc/pam.d/kde password service was not modified."
echo "Templates in /var/lib/mfs-auth were preserved."
