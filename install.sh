#!/bin/sh
# Install/update the MFS100 broker and KDE fingerprint PAM override on Arch Linux.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with: sudo ./install.sh" >&2
    exit 1
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BASE=/usr/local/lib/mfs-auth
PAM_FILE=/etc/pam.d/kde-fingerprint
VENDOR_PAM=/usr/lib/pam.d/kde-fingerprint
OLD_WRAPPER=/usr/local/bin/mfs-pam-verify
NEW_LINE='auth required pam_exec.so quiet type=auth /usr/local/lib/mfs-auth/mfs100-pam-auth'
SYSTEMD_DIR=/etc/systemd/system

[ -x /usr/bin/python3 ] || { echo "Python 3 missing at /usr/bin/python3." >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "systemctl is required." >&2; exit 1; }
[ -f "$VENDOR_PAM" ] && [ ! -L "$VENDOR_PAM" ] || {
    echo "Missing or unsafe vendor PAM file: $VENDOR_PAM" >&2
    exit 1
}
if [ -e "$PAM_FILE" ] || [ -L "$PAM_FILE" ]; then
    [ -f "$PAM_FILE" ] && [ ! -L "$PAM_FILE" ] || {
        echo "$PAM_FILE is not a regular file; refusing." >&2
        exit 1
    }
    SOURCE_PAM=$PAM_FILE
    LOCAL_EXISTS=1
else
    SOURCE_PAM=$VENDOR_PAM
    LOCAL_EXISTS=0
fi

# Use the local override if present; otherwise copy the package's vendor file
# to /etc and replace its optional pam_fprintd line with the MFS100 client.
TMP_PAM=$(mktemp /etc/pam.d/.kde-fingerprint.mfs100.XXXXXX)
trap 'rm -f "$TMP_PAM"' EXIT HUP INT TERM
if ! awk -v replacement="$NEW_LINE" '
  {
    is_old_mfs = 0
    if ($1 == "auth" && $3 == "pam_exec.so") {
      for (i = 4; i <= NF; i++) {
        if ($i == "/usr/local/lib/mfs-auth/mfs100-pam-auth" ||
            $i == "/usr/local/bin/mfs-pam-verify") is_old_mfs = 1
      }
    }
    is_fprintd = (($1 == "auth" || $1 == "-auth") && $3 == "pam_fprintd.so")
    if (is_old_mfs || is_fprintd) {
      print replacement
      found++
      next
    }
    print
  }
  END { if (found != 1) exit 42 }
' "$SOURCE_PAM" > "$TMP_PAM"; then
    echo "Expected exactly one pam_fprintd.so or previous MFS100 pam_exec rule in $SOURCE_PAM." >&2
    echo "No PAM file was changed. Inspect: sudo cat $SOURCE_PAM" >&2
    exit 1
fi

STAMP=$(date +%Y%m%d-%H%M%S)-$$
BACKUP_DIR=/var/backups/mfs100-pam/$STAMP
HAD_PREVIOUS_INSTALL=0
[ -f /var/lib/mfs-auth/last-install-backup ] && HAD_PREVIOUS_INSTALL=1
install -d -o root -g root -m 0700 "$BACKUP_DIR"
if [ "$LOCAL_EXISTS" -eq 1 ]; then
    cp -p "$PAM_FILE" "$BACKUP_DIR/kde-fingerprint.pam"
else
    : > "$BACKUP_DIR/.kde-fingerprint-was-absent"
    chmod 0600 "$BACKUP_DIR/.kde-fingerprint-was-absent"
fi

backup_if_present() {
    source_path=$1
    backup_name=$2
    if [ -e "$source_path" ]; then
        [ ! -L "$source_path" ] || { echo "Refusing symlink: $source_path" >&2; exit 1; }
        cp -p "$source_path" "$BACKUP_DIR/$backup_name"
    fi
}
backup_if_present "$OLD_WRAPPER" mfs-pam-verify
backup_if_present "$BASE/mfs_auth.py" mfs_auth.py
backup_if_present "$BASE/mfs100-pam-auth" mfs100-pam-auth
backup_if_present "$BASE/mfs100-authd.py" mfs100-authd.py
backup_if_present "$BASE/migrate-templates.py" migrate-templates.py
backup_if_present "$BASE/enable-sudo.sh" enable-sudo.sh
backup_if_present "$BASE/disable-sudo.sh" disable-sudo.sh
backup_if_present "$BASE/validate-sudo-system-auth.awk" validate-sudo-system-auth.awk
backup_if_present "$BASE/validate-sudo-service.awk" validate-sudo-service.awk
backup_if_present "$SYSTEMD_DIR/mfs100-auth.service" mfs100-auth.service
backup_if_present "$SYSTEMD_DIR/mfs100-auth.socket" mfs100-auth.socket

# Stop socket activation and the old broker before replacing code. The socket
# is re-enabled below after all files and units are in place.
systemctl stop mfs100-auth.socket mfs100-auth.service >/dev/null 2>&1 || true

# Install fixed-path root-owned programs. The PAM client is not setuid and
# never directly accesses scanner hardware or the protected template store.
install -d -o root -g root -m 0755 "$BASE"
chown root:root "$BASE"
chmod 0755 "$BASE"
install -o root -g root -m 0755 "$SCRIPT_DIR/mfs_auth.py" "$BASE/mfs_auth.py"
install -o root -g root -m 0755 "$SCRIPT_DIR/mfs100-pam-auth" "$BASE/mfs100-pam-auth"
install -o root -g root -m 0755 "$SCRIPT_DIR/mfs100-authd.py" "$BASE/mfs100-authd.py"
install -o root -g root -m 0755 "$SCRIPT_DIR/migrate-templates.py" "$BASE/migrate-templates.py"
install -o root -g root -m 0755 "$SCRIPT_DIR/enable-sudo.sh" "$BASE/enable-sudo.sh"
install -o root -g root -m 0755 "$SCRIPT_DIR/disable-sudo.sh" "$BASE/disable-sudo.sh"
install -o root -g root -m 0644 "$SCRIPT_DIR/validate-sudo-system-auth.awk" "$BASE/validate-sudo-system-auth.awk"
install -o root -g root -m 0644 "$SCRIPT_DIR/validate-sudo-service.awk" "$BASE/validate-sudo-service.awk"

install -d -o root -g root -m 0700 /var/lib/mfs-auth
chown root:root /var/lib/mfs-auth
chmod 0700 /var/lib/mfs-auth
install -o root -g root -m 0644 "$SCRIPT_DIR/systemd/mfs100-auth.service" "$SYSTEMD_DIR/mfs100-auth.service"
install -o root -g root -m 0644 "$SCRIPT_DIR/systemd/mfs100-auth.socket" "$SYSTEMD_DIR/mfs100-auth.socket"
systemctl daemon-reload
systemctl enable --now mfs100-auth.socket

chown root:root "$TMP_PAM"
chmod 0644 "$TMP_PAM"
mv -f "$TMP_PAM" "$PAM_FILE"
trap - EXIT HUP INT TERM

[ ! -e "$OLD_WRAPPER" ] || rm -f "$OLD_WRAPPER"
# Keep a pointer to the pristine (first) backup so uninstall restores the
# original system even after several updates.
if [ "$HAD_PREVIOUS_INSTALL" -eq 0 ] && [ ! -f /var/lib/mfs-auth/first-install-backup ]; then
    printf '%s\n' "$BACKUP_DIR" > /var/lib/mfs-auth/first-install-backup
    chown root:root /var/lib/mfs-auth/first-install-backup
    chmod 0600 /var/lib/mfs-auth/first-install-backup
fi
printf '%s\n' "$BACKUP_DIR" > /var/lib/mfs-auth/last-install-backup
chown root:root /var/lib/mfs-auth/last-install-backup
chmod 0600 /var/lib/mfs-auth/last-install-backup

printf '\nMFS100 KDE fingerprint authenticator installed/updated.\n'
printf 'PAM override: %s\n' "$PAM_FILE"
printf 'Regular password PAM service remains: /etc/pam.d/kde\n'
printf 'Broker socket: /run/mfs100-auth.sock\n'
printf 'Backup: %s\n\n' "$BACKUP_DIR"
printf '%s\n' \
  'If templates are already under /var/lib/mfs-auth, do not migrate again.' \
  'Enable KDE fingerprint selection (as the desktop user):' \
  '  kwriteconfig6 --file kscreenlockerrc --group Authenticators --key Fingerprint true' \
  'Test the KDE PAM client without sudo:' \
  '  env PAM_USER="$USER" PAM_SERVICE=kde-fingerprint PAM_TYPE=auth /usr/local/lib/mfs-auth/mfs100-pam-auth' \
  'Optional: enable sudo fingerprint authentication after reviewing README.md:' \
  '  sudo /usr/local/lib/mfs-auth/enable-sudo.sh'
