#!/usr/bin/env bash
set -euo pipefail
install_dir=/opt/tacacsim
purge=no
while (($#)); do
    case "$1" in
        --install-dir) [[ $# -ge 2 ]] || { echo 'Missing install directory' >&2; exit 1; }; install_dir=$2; shift 2 ;;
        --purge) purge=yes; shift ;;
        -h|--help) echo "Usage: sudo $0 [--install-dir /opt/tacacsim] [--purge]"; echo '--purge permanently deletes the database (users, secrets, accounting).'; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done
fail() { echo "Error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'Run this uninstaller with sudo or as root.'
[[ $install_dir =~ ^/([A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+$ ]] || fail 'Invalid install directory.'
[[ $(realpath -m -- "$install_dir") == "$install_dir" ]] || fail 'Install directory must not contain symlinks.'
[[ -f $install_dir/.tacacsim-install && $(cat "$install_dir/.tacacsim-install") == TACACSimulator ]] || fail 'Directory is not a TACACSimulator installation.'
[[ ! -L $install_dir/data && ! -L $install_dir/bin ]] || fail 'Refusing symlinked installation subdirectories.'
unit=/etc/systemd/system/tacacsim.service
if [[ -e $unit || -L $unit ]]; then
    [[ ! -L $unit ]] && grep -Fxq "# TACACSimulator installation: $install_dir" "$unit" || fail 'Service belongs to another installation; nothing removed.'
    systemctl disable --now tacacsim.service
    rm -- "$unit"
    systemctl daemon-reload
fi
# Remove only known files; never recursively delete an installation directory.
rm -f -- "$install_dir/bin/tacacsim" "$install_dir/server.py" "$install_dir/config.env" "$install_dir/uninstall.sh"
rmdir -- "$install_dir/bin" 2>/dev/null || true
if [[ $purge == yes ]]; then
    rm -f -- "$install_dir/data/tacacs.sqlite3" "$install_dir/data/tacacs.sqlite3-journal" \
        "$install_dir/data/tacacs.sqlite3-wal" "$install_dir/data/tacacs.sqlite3-shm"
    rmdir -- "$install_dir/data" 2>/dev/null || true
    rm -f -- "$install_dir/.tacacsim-install"
    rmdir -- "$install_dir" 2>/dev/null || true
    echo "Uninstalled: $install_dir (database permanently deleted)."
else
    echo "Uninstalled: $install_dir"
    echo "Data preserved: $install_dir/data (reinstall at the same path to reuse it)."
fi
echo 'The unprivileged tacacsim account is retained. Stop any manually started instance separately.'
