#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Install Looking Glass in this folder: Python environment, .env, data folder and the systemd unit file.
# Run it as the user the service will run as (not root). It never uses sudo itself: the last step prints the
# sudo commands that install the service, for you to run.
#
#   deploy/install.sh                 this computer only (127.0.0.1:5000)
#   deploy/install.sh --network       other screens too (0.0.0.0:5000; also set ACCESS_MODE in .env and use HTTPS)
#   deploy/install.sh --port N        listen on port N instead of 5000
#   deploy/install.sh --name NAME     service name (default: looking-glass)
#   deploy/install.sh --no-sources    do not download MISP Galaxy and MITRE ATT&CK now (the weekly refresh does)
set -euo pipefail
cd "$(dirname "$0")/.."
project="$(pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [ -f "$project/deploy/pycache.sh" ]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [ -n "${PYTHONPYCACHEPREFIX:-}" ] || export PYTHONDONTWRITEBYTECODE=1; fi
name="looking-glass"; host="127.0.0.1"; port=5000; sources=1
while [ $# -gt 0 ]; do
  case "$1" in
    --network) host="0.0.0.0"; shift ;;
    --no-sources) sources=0; shift ;;
    --port) port="${2:?--port needs a number}"; shift 2 ;;
    --name) name="${2:?--name needs a value}"; shift 2 ;;
    -h|--help) sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $1 (deploy/install.sh --help)"; exit 1 ;;
  esac
done
case "$port" in ''|*[!0-9]*) echo "--port needs a number"; exit 1 ;; esac
bind="$host:$port"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
[ "$(id -u)" != 0 ] || { echo "Run this as the user the service will run as, not as root."; exit 1; }

step "1. This computer and Python"
command -v python3 >/dev/null || { echo "python3 is missing: sudo apt install python3 python3-venv"; exit 1; }
# Ubuntu 24.04 or later, Python 3.12, 3.13 or 3.14, an x86_64 or aarch64 processor: anything else is refused here,
# before anything is installed (deploy/safe_libraries.py, the one place these rules live)
python3 deploy/safe_libraries.py check-machine
python3 -m venv --help >/dev/null 2>&1 || { echo "python3-venv is missing: sudo apt install python3-venv"; exit 1; }

step "2. Virtual environment and libraries (.venv)"
# only files that match requirements.lock (sha256), from PyPI, else the library repository, else the local copy; a new
# environment beside the running one, and .venv switches to it only when everything matched and installed. A refused
# file is reported (suspected-packages.txt); with no matching file anywhere, nothing changes (docs/INSTALLATION.md).
lib_rc=0
python3 deploy/safe_libraries.py install --lock requirements.lock --venv .venv --part platform \
  --report-dir "${LG_SUPPLY_REPORT_DIR:-$project}" --import flask,pymongo,dotenv,gunicorn,reportlab || lib_rc=$?
if [ "$lib_rc" = 10 ]; then
  echo "WARNING: a library file from one source did not match the lock and was refused; a matching copy was installed."
  echo "         See suspected-packages.txt and report it (docs/INSTALLATION.md, 'When a library file does not match')."
elif [ "$lib_rc" != 0 ]; then
  echo "The libraries were not installed (see above). Nothing was changed in .venv."; exit "$lib_rc"
fi

step "3. Configuration (.env) and data folder"
if [ ! -f .env ]; then
  cp .env.example .env
  echo "created .env from .env.example: fill in MongoDB and MAPBOX_TOKEN (docs/CONFIGURATION.md)"
else
  echo ".env exists (kept)"
fi
chmod 600 .env
if grep -qE '^LG_PORT=' .env; then sed -i "s/^LG_PORT=.*/LG_PORT=$port/" .env; else printf '\n# Port the service listens on (set by deploy/install.sh)\nLG_PORT=%s\n' "$port" >> .env; fi
# the service's name, so deploy/reload.sh (and the certificate renewal) reload the right one when it is not looking-glass
if grep -qE '^LG_SERVICE=' .env; then sed -i "s/^LG_SERVICE=.*/LG_SERVICE=$name/" .env; else printf '# Name of the systemd service (set by deploy/install.sh)\nLG_SERVICE=%s\n' "$name" >> .env; fi
mkdir -p data && chmod 700 data
# only the scripts (a first line starting with #!) are made executable; modules stay plain files, as the file-mode
# check (tests/check_file_modes.py) expects (a fresh installation, 2026-11-19: every .py had been made executable)
find deploy manage security_testing tests tools -maxdepth 1 \( -name '*.sh' -o -name '*.py' \) -type f -print0 \
  | while IFS= read -r -d '' f; do [ "$(head -c2 "$f")" = '#!' ] && chmod +x "$f" || chmod -x "$f"; done

step "4. Service unit (deploy/$name.service)"
# one place writes the service file (deploy/service_unit.py, also used after updates): the code read-only for the
# service, data/ its only writable folder. A port under 1024 (443 for a domain with its certificate): the service may
# bind it, and nothing more; only that one capability is given, every other stays out of reach (CapabilityBoundingSet)
python3 deploy/service_unit.py render --user "$(id -un)" --project "$project" --bind "$bind" --out "deploy/$name.service"
if [ "$port" -lt 1024 ]; then
  echo "port $port is under 1024: the service gets CAP_NET_BIND_SERVICE only (to listen on it), nothing else"
fi
echo "the service may read this folder but write only $project/data (deploy/looking-glass.service.template)"
echo "written for user $(id -un), folder $project, listening on $bind"
if ! pidof systemd >/dev/null 2>&1 && [ ! -d /run/systemd/system ]; then
  echo "systemd is not running here. On WSL, enable it first (docs/INSTALLATION.md, part A1)."
fi

step "5. Name sources: MISP Galaxy and MITRE ATT&CK"
# public lists that explain malware names Malpedia and the researchers do not, and the ATT&CK techniques of reports,
# advisories and CVEs. Only these downloads of public files leave the server; nothing about the constituency is sent.
manage/fetch_offline_names.py --schedule || echo "weekly refresh not scheduled: see docs/OPERATIONS.md (Offline name sources)"
sources_ok=1
if [ "$sources" = 1 ]; then
  echo "downloading the first copies now (about a minute)..."
  # never stops the installation: without them look-ups work as before, and the weekly refresh tries again
  if manage/fetch_offline_names.py --by installer; then
    manage/fetch_offline_names.py --status
  else
    sources_ok=0
    echo "not (all) downloaded now (no internet?): what was saved is kept; the weekly refresh tries again, or run manage/fetch_offline_names.py later"
  fi
fi

step "Next steps"
cat <<EOF
1. Edit .env (MongoDB address and account, MAPBOX_TOKEN):   nano $project/.env
2. Install and start the service (needs sudo):
     sudo cp $project/deploy/$name.service /etc/systemd/system/$name.service
     sudo systemctl daemon-reload
     sudo systemctl enable --now $name
3. Check it:  curl -s localhost:$port/healthz      logs: journalctl -u $name -f
4. Open http://localhost:$port in a browser and choose "Let's get started" to create the first administrator.
   It asks for the one-time setup code: cat $(pwd)/data/setup_code
5. Other screens: deploy/make_tls_cert.sh (HTTPS), ACCESS_MODE in .env, firewall (docs/INSTALLATION.md).
EOF
if [ "$sources" = 0 ] || [ "$sources_ok" = 0 ]; then
  echo "6. MISP Galaxy and MITRE ATT&CK are not downloaded yet: $project/manage/fetch_offline_names.py (or wait for Monday's refresh)"
fi
