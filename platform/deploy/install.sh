#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Install Looking Glass in this folder: Python environment, .env, data folder, then every unit it ships.
# Run it as the user the service will run as (never root). Everything runs as you; the last step asks for your sudo
# password once, for the unit files only (deploy/service_unit.py install --all --add-missing: the web service, the
# unusual-activity and organisational patterns timers, the update helper; connectors stay opt-in). Run it again after
# filling in a new .env: a rerun changes only what is missing or out of date.
#
#   deploy/install.sh                 this computer only (127.0.0.1:5000)
#   deploy/install.sh --network       other screens too (0.0.0.0:5000; also set ACCESS_MODE in .env and use HTTPS)
#   deploy/install.sh --port N        listen on port N instead of 5000
#   deploy/install.sh --name NAME     service name (default: looking-glass)
#   deploy/install.sh --no-sources    do not download MISP Galaxy and MITRE ATT&CK now (the weekly refresh does)
#   deploy/install.sh --skip-web --skip-unusual --skip-hostpat --skip-update-helper    leave that unit to you
#   deploy/install.sh --skip-units    leave every unit to you (kept in .env as LG_SKIP_UNITS; updates add none of them)
#   deploy/install.sh --no-unit-step  this run only: no unit step (the guided installer installs each unit itself)
set -euo pipefail
cd "$(dirname "$0")/.."
project="$(pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
name="looking-glass"; host="127.0.0.1"; port=5000; sources=1; skips=""; unit_step=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --network) host="0.0.0.0"; shift ;;
    --no-sources) sources=0; shift ;;
    --port) port="${2:?--port needs a number}"; shift 2 ;;
    --name) name="${2:?--name needs a value}"; shift 2 ;;
    --skip-web) skips="$skips,web"; shift ;;
    --skip-unusual) skips="$skips,unusual"; shift ;;
    --skip-hostpat) skips="$skips,hostpat"; shift ;;
    --skip-update-helper) skips="$skips,update"; shift ;;
    --skip-units) skips="$skips,all"; shift ;;
    --no-unit-step) unit_step=0; shift ;;
    -h|--help) sed -n '4,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $1 (deploy/install.sh --help)"; exit 1 ;;
  esac
done
case "$port" in ''|*[!0-9]*) echo "--port needs a number"; exit 1 ;; esac
bind="$host:$port"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
[[ "$(id -u)" != 0 ]] || { echo "Run this as the user the service will run as, not as root."; exit 1; }
# --name: the one name rule (deploy/service_unit.py name-check; it says why when it refuses)
command -v python3 >/dev/null || { echo "python3 is missing: sudo apt install python3 python3-venv"; exit 1; }
python3 -I -X "$LG_PYX" deploy/service_unit.py name-check --name "$name" || exit 1

step "1. This computer and Python"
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
if [[ "$lib_rc" = 10 ]]; then
  echo "WARNING: a library file from one source did not match the lock and was refused; a matching copy was installed."
  echo "         See suspected-packages.txt and report it (docs/INSTALLATION.md, 'When a library file does not match')."
elif [[ "$lib_rc" != 0 ]]; then
  echo "The libraries were not installed (see above). Nothing was changed in .venv."; exit "$lib_rc"
fi

step "3. Configuration (.env) and data folder"
env_new=0
if [[ ! -f .env ]]; then
  cp .env.example .env; env_new=1
  echo "created .env from .env.example: fill in MongoDB and MAPBOX_TOKEN (docs/CONFIGURATION.md)"
else
  echo ".env exists (kept)"
fi
chmod 600 .env
if grep -qE '^LG_PORT=' .env; then sed -i "s/^LG_PORT=.*/LG_PORT=$port/" .env; else printf '\n# Port the service listens on (set by deploy/install.sh)\nLG_PORT=%s\n' "$port" >> .env; fi
# the service's name, so deploy/reload.sh (and the certificate renewal) reload the right one when it is not looking-glass
if grep -qE '^LG_SERVICE=' .env; then sed -i "s/^LG_SERVICE=.*/LG_SERVICE=$name/" .env; else printf '# Name of the systemd service (set by deploy/install.sh)\nLG_SERVICE=%s\n' "$name" >> .env; fi
# the units left to you (--skip-*): kept, so a rerun and every update leave them out too; no --skip-* keeps the value
if [[ -n "$skips" ]]; then
  skips="${skips#,}"
  if grep -qE '^LG_SKIP_UNITS=' .env; then sed -i "s/^LG_SKIP_UNITS=.*/LG_SKIP_UNITS=$skips/" .env
  else printf '# Units install and update leave to you: web, unusual, hostpat, update or all (set by deploy/install.sh)\nLG_SKIP_UNITS=%s\n' "$skips" >> .env; fi
  echo "LG_SKIP_UNITS=$skips (in .env): these units are left to you"
fi
mkdir -p data && chmod 700 data
# only the scripts (a first line starting with #!) are made executable; modules stay plain files, as the file-mode
# check (tests/check_file_modes.py) expects (a fresh installation, 2026-11-19: every .py had been made executable)
find deploy manage security_testing tests tools -maxdepth 1 \( -name '*.sh' -o -name '*.py' \) -type f -print0 \
  | while IFS= read -r -d '' f; do [[ "$(head -c2 "$f")" = '#!' ]] && chmod +x "$f" || chmod -x "$f"; done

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
if ! pidof systemd >/dev/null 2>&1 && [[ ! -d /run/systemd/system ]]; then
  echo "systemd is not running here. On WSL, enable it first (docs/INSTALLATION.md, part A1)."
fi

step "5. Name sources: MISP Galaxy and MITRE ATT&CK"
# public lists that explain malware names Malpedia and the researchers do not, and the ATT&CK techniques of reports,
# advisories and CVEs. Only these downloads of public files leave the server; nothing about the constituency is sent.
manage/fetch_offline_names.py --schedule || echo "weekly refresh not scheduled: see docs/OPERATIONS.md (Offline name sources)"
sources_ok=1
if [[ "$sources" = 1 ]]; then
  echo "downloading the first copies now (about a minute)..."
  # never stops the installation: without them look-ups work as before, and the weekly refresh tries again
  if manage/fetch_offline_names.py --by installer; then
    manage/fetch_offline_names.py --status
  else
    sources_ok=0
    echo "not (all) downloaded now (no internet?): what was saved is kept; the weekly refresh tries again, or run manage/fetch_offline_names.py later"
  fi
fi

step "6. The units: the web service and its timers (one sudo)"
# the same shared step as every update (deploy/service_unit.py install --all): what is missing is added, what is out
# of date replaced, the rest left alone; LG_SKIP_UNITS in .env leaves kinds out. Never with a .env made just now:
# the service would start without its MongoDB account; fill it in and run this script again.
units_rc=0
if [[ "$unit_step" = 0 ]]; then
  # the guided installer (install.sh beside platform/) installs each unit itself, step by step, after this script;
  # only for this run, nothing kept in .env (updates still add what is missing)
  echo "left to the guided installer (--no-unit-step): it installs the service and its timers next"
elif [[ "$env_new" = 1 ]]; then
  units_rc=3; echo "not now: .env was just made from the example. Fill it in, then run deploy/install.sh again (it installs the units)."
elif ! pidof systemd >/dev/null 2>&1 && [[ ! -d /run/systemd/system ]]; then
  units_rc=3; echo "not now: systemd is not running here (docs/INSTALLATION.md, part A1)."
else
  python3 deploy/service_unit.py install --all --add-missing --name "$name" || units_rc=$?
fi
case "$units_rc" in
  0) [[ "$unit_step" = 0 ]] || echo "every unit installed and running: deploy/service_unit.py health" ;;
  6) echo "WARNING: installed, but a timer is not running (named above, with its fix). Then: deploy/service_unit.py health" ;;
  *) echo "Units NOT installed yet (exit $units_rc). When ready: deploy/service_unit.py install --all --add-missing" ;;
esac

step "Next steps"
cat <<EOF
1. Edit .env if you have not (MongoDB address and account, MAPBOX_TOKEN), then run deploy/install.sh again:
     nano $project/.env
2. Check it:  deploy/service_unit.py health      curl -s localhost:$port/healthz      logs: journalctl -u $name -f
3. Open http://localhost:$port in a browser and choose "Let's get started" to create the first administrator.
   It asks for the one-time setup code: cat $(pwd)/data/setup_code
4. Other screens: deploy/make_tls_cert.sh (HTTPS), ACCESS_MODE in .env, firewall (docs/INSTALLATION.md).
EOF
if [[ "$sources" = 0 ]] || [[ "$sources_ok" = 0 ]]; then
  echo "5. MISP Galaxy and MITRE ATT&CK are not downloaded yet: $project/manage/fetch_offline_names.py (or wait for Monday's refresh)"
fi
exit "$units_rc"
