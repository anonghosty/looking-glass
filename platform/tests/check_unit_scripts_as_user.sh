#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# P02-1: deploy/unusual_timer.sh, update_helper.sh and connectors_timer.sh install render their unit files with
# deploy/service_unit.py render-unit AS THE INSTALLATION'S USER (the platform folder's owner), also when the installer
# runs them with sudo (install.sh: sudo bash deploy/unusual_timer.sh install). service_unit.py refuses every command
# as root but ca-copy and --as-user ("Refused: run it as the installation's user", exit 2), so a render-unit run as
# root stops the script (set -e) and the unit is never installed.
#
# Nothing runs as root and nothing outside a temporary folder is touched: each script runs on a copy of itself in a
# temporary platform folder, with stand-ins first on PATH:
#   id       says uid 0 when FAKE_ROOT=1 (as under sudo), else the real answer
#   sudo     "sudo -u USER CMD..." runs CMD with LG_FAKE_AS=USER (the account it would run as); any other sudo step
#            (install, systemctl) is only logged, never run
#   python3  logs the account it runs as and its arguments; for deploy/service_unit.py it does what service_unit.py
#            main() does with the account: as root without --as-user (and not ca-copy) "Refused: run it as the
#            installation's user", exit 2; else render-unit writes its --out file
# Per script, two runs: as root (FAKE_ROOT=1, the installer's case) and as the folder's owner (by hand). Each must
# exit 0, print no "Refused", run render-unit exactly twice, every time as the folder's owner, and leave both unit
# files; under sudo the run gets the no-compiled-Python prefix (LG_PYX_OTHER), never the caller's own folder.
# NOT covered: the real service_unit.py, real sudo/systemd and real root (a fresh install, stage 10, proves those:
# no "Refused" in its log, the units present and active).
#
# Run: bash tests/check_unit_scripts_as_user.sh [PLATFORM_FOLDER]   (default: the folder this test is in; exit 1 on a
# failure). Run it as an account that is not root.
set -u
here="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
platform="$(cd "${1:-$here}" && pwd)"
checks=0; fails=0
ok() {  # ok LABEL INFO COMMAND...: the row passes when COMMAND succeeds; INFO is printed with a failure
  local label="$1" info="$2"; shift 2
  checks=$((checks + 1))
  if "$@"; then echo "  ok   $label"; else fails=$((fails + 1)); echo "  FAIL $label${info:+  [$info]}"; fi
}
lacks() { ! printf '%s\n' "$1" | grep -qF -- "$2"; }   # lacks TEXT WORD: WORD is not in TEXT
if [[ "$(id -u)" = 0 ]]; then echo "FAIL: run this check as an account that is not root (it stands in for root itself)"; exit 1; fi
me="$(id -un)"
T="$(mktemp -d "${TMPDIR:-/tmp}/lg-unit-as-user.XXXXXX")"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"
realid="$(command -v id)"
cat > "$T/bin/id" <<EOF
#!/usr/bin/env bash
if [ "\${FAKE_ROOT:-}" = 1 ] && [ "\$*" = "-u" ]; then echo 0; exit 0; fi
exec "$realid" "\$@"
EOF
cat > "$T/bin/sudo" <<'EOF'
#!/usr/bin/env bash
echo "sudo $*" >> "$LG_STUB_LOG"
if [ "${1:-}" = -u ]; then u="$2"; shift 2; exec env LG_FAKE_AS="$u" "$@"; fi
exit 0
EOF
cat > "$T/bin/python3" <<EOF
#!/usr/bin/env bash
if [ -n "\${LG_FAKE_AS:-}" ]; then as="\$LG_FAKE_AS"; elif [ "\${FAKE_ROOT:-}" = 1 ]; then as=root; else as="\$("$realid" -un)"; fi
echo "python3 as=\$as \$*" >> "\$LG_STUB_LOG"
su=0; argv=(); for a in "\$@"; do
  if [ "\$su" = 1 ]; then argv+=("\$a"); fi
  case "\$a" in */deploy/service_unit.py) su=1 ;; esac
done
[ "\$su" = 1 ] || exit 0
as_user=0; out=""; prev=""
for a in "\${argv[@]}"; do
  [ "\$a" = --as-user ] && as_user=1
  [ "\$prev" = --out ] && out="\$a"
  prev="\$a"
done
if [ "\$as" = root ] && [ "\${argv[0]:-}" != ca-copy ] && [ "\$as_user" = 0 ]; then
  echo "Refused: run it as the installation's user; it asks for your sudo password once."; exit 2
fi
if [ "\${argv[0]:-}" = render-unit ] && [ -n "\$out" ]; then echo "# made by the stand-in as \$as" > "\$out"; fi
exit 0
EOF
chmod 755 "$T/bin/id" "$T/bin/sudo" "$T/bin/python3"

for s in unusual_timer.sh update_helper.sh connectors_timer.sh hostpat_timer.sh; do
  case "$s" in update_helper.sh) parts="service path"; suffix=update ;; unusual_timer.sh) parts="service timer"; suffix=unusual ;;
               hostpat_timer.sh) parts="service timer"; suffix=hostpat ;;     # the organisational patterns timer (P2)
               *) parts="service timer"; suffix=connectors ;; esac
  for mode in root user; do
    who="root (as the installer runs it, with sudo)"; [[ "$mode" = user ]] && who="the folder's owner (by hand)"
    echo "$s install, run as $who"
    p="$T/$s-$mode/platform"
    mkdir -p "$p/deploy" "$p/data"
    echo "SECRET_KEY=made-up-for-the-check" > "$p/.env"
    cp "$platform/deploy/$s" "$p/deploy/$s"
    [[ ! -f "$platform/deploy/pycache.sh" ]] || cp "$platform/deploy/pycache.sh" "$p/deploy/pycache.sh"
    : > "$p/deploy/service_unit.py"
    log="$T/$s-$mode.log"; : > "$log"
    fr=0; [[ "$mode" = root ]] && fr=1
    out="$(cd "$T" && env PATH="$T/bin:$PATH" LG_STUB_LOG="$log" FAKE_ROOT="$fr" PYTHONPYCACHEPREFIX="$T/caller-pyc" \
           HOME="$T" bash "$p/deploy/$s" install 2>&1)"; rc=$?
    ok "exit 0 (rc=$rc)" "$(printf '%s\n' "$out" | tail -3 | tr '\n' ' ')" [ "$rc" = 0 ]
    ok "no \"Refused\" in its output" "$(printf '%s\n' "$out" | grep Refused | head -1)" lacks "$out" Refused
    # the renderer's own runs (the python3 stand-in's lines; a "sudo -u" line is the step that started one)
    renders="$(grep '^python3 .*/deploy/service_unit.py render-unit' "$log")"
    n="$(printf '%s\n' "$renders" | grep -c 'render-unit')"
    ok "render-unit ran twice ($n)" "" [ "$n" = 2 ]
    bad="$(printf '%s\n' "$renders" | grep -v "^python3 as=$me ")"
    [[ "$n" = 2 ]] || bad="${bad}(render-unit ran $n times)"
    ok "every render-unit ran as the folder's owner ($me), never as root" "$(printf '%s\n' "$bad" | head -1 | cut -c1-160)" \
       [ -z "$bad" ]
    if [[ "$mode" = root ]]; then
      viasudo="$(grep -c "^sudo -u $me python3 .*/deploy/service_unit.py render-unit" "$log")"
      ok "as root: each render-unit went through sudo -u $me ($viasudo)" "" [ "$viasudo" = 2 ]
      ok "as root: the sudo -u run gets the no-compiled-Python prefix, not the caller's folder" "$renders" \
         lacks "$renders" "$T/caller-pyc"
    fi
    name="looking-glass-$suffix"; missing=""
    for x in $parts; do [[ -f "$p/deploy/$name.$x" ]] || missing="$missing $name.$x"; done
    ok "both unit files written into deploy/" "missing:$missing" [ -z "$missing" ]
  done
done
echo "$checks checks, $fails failed"
[[ "$fails" = 0 ]]
