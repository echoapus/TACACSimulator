#!/usr/bin/env bash
set -euo pipefail

install_dir=/opt/tacacsim
while (($#)); do
    case "$1" in
        --install-dir) [[ $# -ge 2 ]] || { echo 'Missing install directory' >&2; exit 1; }; install_dir=$2; shift 2 ;;
        -h|--help) echo "Usage: sudo $0 [--install-dir /opt/tacacsim]"; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done
fail() { echo "Error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'Run this installer with sudo or as root.'
[[ $(uname -s) == Linux ]] || fail 'This installer supports Linux only.'
[[ $install_dir =~ ^/([A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+$ ]] || fail 'Use an absolute directory containing letters, digits, underscores, hyphens, and slashes.'
[[ $(realpath -m -- "$install_dir") == "$install_dir" ]] || fail 'Install directory must not contain symlinks.'
case "$install_dir" in /|/opt|/usr|/etc|/var|/home|/root|/tmp) fail 'Choose an application subdirectory.' ;; esac
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ -f $source_dir/server.py && -f $source_dir/uninstall.sh ]] || fail 'Keep install.sh, uninstall.sh, and server.py together.'
for tool in python3 install getent useradd setpriv; do
    command -v "$tool" >/dev/null || fail "Required command not found: $tool"
done
python_bin=$(command -v python3)
[[ $python_bin =~ ^/[A-Za-z0-9_./-]+$ ]] || fail 'Python executable path contains unsupported characters.'
"$python_bin" -c 'import sys, sqlite3, hashlib; assert sys.version_info >= (3,11), "Python 3.11+ required"; hashlib.scrypt(b"test", salt=b"test", n=16384, r=8, p=1)' || fail 'Python 3.11+ with SQLite and scrypt is required.'
[[ ! -e $install_dir || -f $install_dir/.tacacsim-install ]] || fail 'Install directory already exists and is not a TACACSimulator installation.'
# Existing code/config is never overwritten by a second installation.
[[ ! -e $install_dir/bin/tacacsim && ! -e $install_dir/config.env ]] || fail 'Already installed; uninstall first (data is preserved by default).'
for entry in bin data server.py config.env uninstall.sh .tacacsim-install; do
    [[ ! -L $install_dir/$entry ]] || fail 'Refusing symlinked installation files or subdirectories.'
done
unit=/etc/systemd/system/tacacsim.service
[[ ! -e $unit && ! -L $unit ]] || fail 'tacacsim.service already exists; uninstall its installation first.'

while true; do
    read -rp 'Web binding port [8080]: ' web_port
    web_port=${web_port:-8080}
    if [[ $web_port =~ ^[0-9]{1,5}$ ]] && ((10#$web_port >= 1 && 10#$web_port <= 65535 && 10#$web_port != 49)); then
        web_port=$((10#$web_port)); break
    fi
    echo 'Enter a port from 1 to 65535, other than TACACS+ port 49.'
done
while true; do
    read -rp 'Web binding IPv4 address [127.0.0.1] (0.0.0.0 for all interfaces): ' web_host
    web_host=${web_host:-127.0.0.1}
    if "$python_bin" -c 'import ipaddress, sys; ipaddress.IPv4Address(sys.argv[1])' "$web_host" 2>/dev/null; then break; fi
    echo 'Enter a valid IPv4 address.'
done
while true; do
    read -rp 'Run as a systemd service and start at boot? [Y/n]: ' service
    case "${service,,}" in ''|y|yes) service=yes; break ;; n|no) service=no; break ;; *) echo 'Enter yes or no.' ;; esac
done
if [[ $service == yes ]]; then
    case "$install_dir" in /home/*|/root/*|/tmp/*|/var/tmp/*) fail 'For service installation choose a persistent path outside home and temporary directories (for example /opt/tacacsim).' ;; esac
    command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || fail 'systemd is not running; rerun and choose no for service installation.'
fi
if ! getent passwd tacacsim >/dev/null; then
    useradd --system --user-group --home-dir "$install_dir" --shell /usr/sbin/nologin tacacsim
fi
[[ $(id -u tacacsim) -ne 0 ]] || fail 'The tacacsim account must be unprivileged.'
getent group tacacsim >/dev/null || fail 'The tacacsim group is missing.'
umask 077
install -d -m 755 "$install_dir" "$install_dir/bin"
install -d -m 700 -o tacacsim -g tacacsim "$install_dir/data"
install -m 644 "$source_dir/server.py" "$install_dir/server.py"
install -m 755 "$source_dir/uninstall.sh" "$install_dir/uninstall.sh"
printf 'TACACSimulator\n' > "$install_dir/.tacacsim-install"
{
    printf 'WEB_HOST=%q\nWEB_PORT=%q\n' "$web_host" "$web_port"
} > "$install_dir/config.env"
chmod 640 "$install_dir/config.env"
chown root:tacacsim "$install_dir/config.env"
# The executable and configuration remain root-owned; only data is service-writable.
{
    printf '#!/usr/bin/env bash\nset -euo pipefail\n'
    printf 'APP_DIR=%q\nPYTHON=%q\n' "$install_dir" "$python_bin"
    cat <<'LAUNCHER'
source "$APP_DIR/config.env"
args=("$PYTHON" -u "$APP_DIR/server.py" --database "$APP_DIR/data/tacacs.sqlite3"
      --tacacs-host 0.0.0.0 --tacacs-port 49 --web-host "$WEB_HOST" --web-port "$WEB_PORT" "$@")
if [[ $EUID -eq 0 ]]; then
    exec setpriv --reuid=tacacsim --regid=tacacsim --init-groups \
        --bounding-set=-all,+net_bind_service --inh-caps=-all,+net_bind_service \
        --ambient-caps=-all,+net_bind_service --no-new-privs "${args[@]}"
fi
exec "${args[@]}"
LAUNCHER
} > "$install_dir/bin/tacacsim"
chmod 755 "$install_dir/bin/tacacsim"

if [[ $service == yes ]]; then
    unit_tmp=$(mktemp)
    trap 'rm -f -- "$unit_tmp"' EXIT
    cat > "$unit_tmp" <<UNIT
# TACACSimulator installation: $install_dir
[Unit]
Description=TACACS+ Server and Web Administration Portal
After=network.target

[Service]
Type=simple
User=tacacsim
Group=tacacsim
WorkingDirectory=$install_dir
ExecStart=$install_dir/bin/tacacsim
Restart=on-failure
RestartSec=3
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=$install_dir/data

[Install]
WantedBy=multi-user.target
UNIT
    install -m 644 "$unit_tmp" "$unit"
    systemctl daemon-reload
    systemctl enable --now tacacsim.service
    # Poll the portal until it is ready.
    if ! "$python_bin" - "$web_host" "$web_port" <<'CHECK'
import http.client
import sys
import time
host, port = sys.argv[1], int(sys.argv[2])
if host == '0.0.0.0':
    host = '127.0.0.1'
for _ in range(20):
    connection = http.client.HTTPConnection(host, port, timeout=1)
    try:
        connection.request('GET', '/')
        response = connection.getresponse()
        if response.status == 200:
            break
    except OSError:
        pass
    finally:
        connection.close()
    time.sleep(0.5)
else:
    sys.exit('Portal did not become ready; inspect journalctl -u tacacsim.service')
CHECK
    then
        systemctl --no-pager --full status tacacsim.service || true
        fail 'Service readiness check failed. Installation retained for diagnosis.'
    fi
    systemctl is-active --quiet tacacsim.service || fail 'Service is not running.'
    systemctl --no-pager --full status tacacsim.service
else
    echo 'Service: not installed (manual start only).'
fi
if [[ $web_host == 0.0.0.0 || $web_host == 127.0.0.1 ]]; then display_host=localhost; else display_host=$web_host; fi
printf '\nInstalled: %s/bin/tacacsim\nWeb UI: http://%s:%s\nManual start: sudo %s/bin/tacacsim\nUninstall: sudo %s/uninstall.sh --install-dir %s\n' \
    "$install_dir" "$display_host" "$web_port" "$install_dir" "$install_dir" "$install_dir"
