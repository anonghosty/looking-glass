#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Caddy in front of Looking Glass for a certificate bought for a domain (the installer's public HTTPS choice).
#
# Why: Looking Glass's own server (gunicorn, one process, 8 threads) can be held up by a few deliberately slow
# connections. Caddy takes the public port, reads every request in full under strict time limits (headers within
# 10 s), and only then hands it to Looking Glass, which listens on this computer only (127.0.0.1) and keeps serving
# HTTPS there with the same certificate. Caddy checks that certificate like a browser (no "skip verification").
#
# Caddy comes from its own signed apt repository; the signing key is accepted only with the fingerprint below
# (checked against the Ubuntu and keys.openpgp.org key servers, 2026-11-23). Caddy gets its own root-owned copy
# of the certificate in /etc/caddy/looking-glass/; it fetches no certificate itself (no outside connection),
# has no admin endpoint, staples no OCSP answer (no call to the certificate authority), and speaks HTTP/1.1 and HTTP/2
# over TCP only. Its service is locked down (systemd drop-in) and kept within memory and process limits; a firewall
# table of Looking Glass's own lets Caddy send only to this computer and limits each address to 100 connections at
# once (--conn-limit). No fingerprint: no answer names Caddy (no
# Server, Via or Alt-Svc header; its error answers carry no body naming it). An /etc/caddy/Caddyfile that Looking
# Glass did not write is never replaced (only the caddy package's untouched sample is, and it is kept aside).
#
# Internal installations (ACCESS_MODE=private, the user 2026-11-24: an insider's slow connections must not hold Looking
# Glass up either) use --internal instead of --domain: Caddy answers on the port for whatever name or address people
# use, with the installation's own certificate (self-signed, deploy/make_tls_cert.sh, or the organisation's), and checks
# Looking Glass behind it against that same certificate (the name it is for, read from the certificate).
#
# Run as root (sudo), from the platform folder or with --project:
#   deploy/caddy_front.sh setup  --domain D --public-port P --backend-port B [--ca-bundle FILE] [--project DIR]
#   deploy/caddy_front.sh setup  --internal --public-port P --backend-port B [--ca-bundle FILE] [--project DIR]
#   deploy/caddy_front.sh adopt  [--yes] [--project DIR]
#                       an installation that is already running, without Caddy (the user, 2026-11-25): reads it as it
#                       is (.env, the service's address and port, its certificate), says what will change and asks once,
#                       then moves Looking Glass to 127.0.0.1 behind Caddy on the same port people use. If a step
#                       fails, everything is put back as it was. A copy of what it changes is kept in backups/.
#   deploy/caddy_front.sh trust-proxy [--project DIR]   TRUST_PROXY=1 in the platform's .env, nothing else (the installer,
#                       when Caddy comes in front of an installation whose .env is kept); adopt writes it the same way
#   deploy/caddy_front.sh sync   [--project DIR]    copy a renewed certificate to Caddy and restart it
#   deploy/caddy_front.sh render --domain D --public-port P --backend-port B [--ca-bundle FILE]   print the Caddyfile
#   deploy/caddy_front.sh update                    Caddy's newest version (key checked; ours kept; checked through it)
#   deploy/caddy_front.sh status                    where it points, installed / newest version, automatic updates
#   deploy/caddy_front.sh remove                    Looking Glass's Caddyfile and certificate copy (the package stays)
#   deploy/caddy_front.sh table-owner --public-port P < LISTING   whose is a saved `nft list table inet lg_caddy` (no root)
set -Eeuo pipefail
_pc="$(dirname "$(readlink -f "$0")")/pycache.sh"   # no compiled Python beside the code (deploy/pycache.sh)
# shellcheck source=/dev/null disable=SC2034  # pycache.sh is found at run time; LG_PYX and LG_PYX_OTHER are set alike in every script, not every script uses both
if [[ -f "$_pc" ]]; then . "$_pc"
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
# never a silent stop (2026-11-26: adopt answered with nothing on a server): any step that fails says where and what
# (said once, by the script itself: not again by each $( ) inside it)
on_err() {
  [[ "$BASHPID" = "$$" ]] || [[ -n "${LG_IN_STEP:-}" ]] || return 0     # adopt's Caddy step runs in its own process
  echo "caddy_front: stopped at line $2, at: $3 (exit $1). Nothing after that step was done." >&2
}
trap 'on_err $? $LINENO "$BASH_COMMAND"' ERR
CADDY_MIN="2.9.0"    # the lowest version that takes all of render's settings (caddy_version)
KEY_FP="65760C51EDEA2017CEA2CA15155B6D79CA56EA34"
KEY_URL="https://dl.cloudsmith.io/public/caddy/stable/gpg.key"
UPSTREAM_CONNS=6     # Caddy's connections to Looking Glass at once: below its 8 threads (see render)
BODY_MAX=27MB        # just above the largest request body Looking Glass takes (26 000 000 bytes, insider.py BODY_LIMITS)
REPO="https://dl.cloudsmith.io/public/caddy/stable/deb/debian"
KEYRING="/usr/share/keyrings/caddy-stable-archive-keyring.gpg"
LIST="/etc/apt/sources.list.d/caddy-stable.list"
PIN="/etc/apt/preferences.d/caddy-stable"
CONF="/etc/caddy/Caddyfile"
CERTS="/etc/caddy/looking-glass"
LOGS="/var/log/looking-glass-caddy"      # who asked for what, also what never reached Looking Glass (render, log_folder)
MARK="# Managed by Looking Glass (deploy/caddy_front.sh): changes here are replaced by the next setup or renewal."
DROPIN="/etc/systemd/system/caddy.service.d/looking-glass.conf"
# Caddy's security updates install by themselves: Ubuntu's automatic updates take only Ubuntu's own archives unless
# told otherwise, and Caddy faces the internet (its repository's Release file says Origin: cloudsmith/caddy/stable)
AUTOUPD="/etc/apt/apt.conf.d/52looking-glass-caddy"
# Ubuntu's /etc/nftables.conf begins with "flush ruleset": when the nftables service starts or reloads, Looking
# Glass's table is loaded again right after, so Caddy's limits never silently disappear
NFT_DROPIN="/etc/systemd/system/nftables.service.d/looking-glass-caddy.conf"

# The caddy package's own unit runs with CAP_NET_ADMIN, writes its whole environment to the log (--environ) and sees
# most of the system (systemd-analyze security: 8.8 EXPOSED). Caddy faces the internet, so it is locked down like
# Looking Glass's own service: only the right to listen on a low port, nothing writable but its own state folder,
# no new privileges, no devices, kernel settings or other users' homes, the usual system calls only. It starts again by
# itself after a fault.
hardening() {
  cat <<'EOF'
# Managed by Looking Glass (deploy/caddy_front.sh): Caddy faces the internet, so it runs locked down.
[Service]
ExecStart=
ExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile
ExecReload=
AmbientCapabilities=
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/caddy -/var/log/looking-glass-caddy
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# a full log is put aside and the new one gets the old one's owner: that call only. Without CAP_CHOWN (the bounding set
# above) Caddy can give no file to another account; refused, the call would end Caddy (the real machine, 2026-12-25)
SystemCallFilter=@chown
UMask=0077
# the package's unit leaves Caddy down when it ends by a fault
Restart=on-failure
RestartSec=5
# within bounds: a flood cannot make Caddy take the server's memory or processes from Looking Glass
MemoryMax=1G
TasksMax=512
# the firewall rules below, loaded (as root, the '+') before every start
ExecStartPre=+/usr/sbin/nft -f /etc/caddy/looking-glass/firewall.nft
EOF
}

# The firewall (nftables, a table of Looking Glass's own): Caddy may send only to this computer (Looking Glass on
# 127.0.0.1) and answer connections already open, so even a compromised Caddy cannot reach out; and one address may
# hold at most CONN_LIMIT connections to the public port at once (this computer itself is not counted).
firewall() {
  cat <<EOF
# Managed by Looking Glass (deploy/caddy_front.sh): loaded before Caddy starts.
table inet lg_caddy
delete table inet lg_caddy
table inet lg_caddy {
	set conn4 {
		type ipv4_addr
		flags dynamic
	}
	set conn6 {
		type ipv6_addr
		flags dynamic
	}
	chain inbound {
		type filter hook input priority filter; policy accept;
		ip saddr 127.0.0.0/8 accept
		ip6 saddr ::1 accept
		tcp dport $pport ct state new add @conn4 { ip saddr ct count over $limit } counter reject with tcp reset
		tcp dport $pport ct state new add @conn6 { ip6 saddr ct count over $limit } counter reject with tcp reset
	}
	chain outbound {
		type filter hook output priority filter; policy accept;
		meta skuid "caddy" ip daddr 127.0.0.0/8 accept
		meta skuid "caddy" ip6 daddr ::1 accept
		meta skuid "caddy" ct state established,related accept
		meta skuid "caddy" counter drop
	}
}
EOF
}

# Whose is table inet lg_caddy (2026-12-17)? Its name is fixed, so where installations share one network stack (WSL
# distributions do) it may be another's: setup, adopt, sync, update and remove refuse, before any change, a table whose
# rules name another public port or none. table_owner only reads (stdin: the listing); table_guard asks nftables.
table_owner() {   # <this installation's public port>: 0 = no such table, or ours; 1 = another's (why on stdout)
  local lst ports
  lst="$(cat)"
  # read from the variable, never through a pipe to an early-exit reader: a listing larger than the pipe buffer (the
  # connection sets hold one element per client address) would end the pipe early and read as "no such table"
  grep -qE '^[[:space:]]*table inet lg_caddy([[:space:]{]|$)' <<< "$lst" || return 0
  ports="$(sed -n 's/.*tcp dport \([0-9]\{1,5\}\) ct state new add @conn[46] .*/\1/p' <<< "$lst" | sort -u | tr '\n' ' ')"
  ports="${ports% }"
  if [[ -z "${1:-}" ]]; then echo "the firewall table inet lg_caddy is here, but this installation's public port could not be read (its Caddyfile, $CONF); check the Caddyfile"; return 1; fi
  if [[ -z "$ports" ]]; then echo "the firewall table inet lg_caddy here names no public port of Looking Glass's"; return 1; fi
  if [[ "$ports" != "$1" ]]; then echo "the firewall table inet lg_caddy here is for port $ports, not $1: another installation sharing this network, or this one on its earlier port, made it"; return 1; fi
  return 0
}
table_guard() {
  local lst why
  command -v nft >/dev/null 2>&1 || return 0
  lst="$(nft list table inet lg_caddy 2>/dev/null || true)"
  why="$(printf '%s\n' "$lst" | table_owner "$pport")" && return 0
  die "$why. Nothing changed. See it: sudo nft list table inet lg_caddy (installations sharing one network stack cannot each have Caddy in front)"
}

cmd="${1:-}"; [[ $# -gt 0 ]] && shift
project="$(cd "$(dirname "$0")/.." && pwd)"; domain=""; pport=""; bport=""; cab=""; limit=100; internal=0; name=""; yes=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes) yes=1; shift ;;
    --conn-limit) limit="$2"; shift 2 ;;
    --domain) domain="${2,,}"; shift 2 ;;
    --internal) internal=1; shift ;;
    --public-port) pport="$2"; shift 2 ;;
    --backend-port) bport="$2"; shift 2 ;;
    --ca-bundle) cab="$2"; shift 2 ;;
    --project) project="$2"; shift 2 ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
done
die() { echo "caddy_front: $*" >&2; exit 1; }
need_root() { [[ "$(id -u)" = 0 ]] || die "run it with sudo"; }
# A file of the installation's data/ (the service's user may change it): read as that user, never as root, and never
# through a link (the file itself, opened with O_NOFOLLOW; a folder on the way that is a link is refused too). Its
# content goes to stdout. Refused (exit 1, said) when it is a link or not a plain file.
read_data() {
  local f="$1" o
  case "$f" in "$project"/data/*) ;; *) cat -- "$f"; return ;; esac
  local rel="${f#"$project"/}" part="$project"
  local IFS=/
  for seg in $rel; do part="$part/$seg"; [[ -L "$part" ]] && { echo "caddy_front: $part is a link: refused (data/ is read as it is, never through a link)" >&2; return 1; }; done
  [[ -f "$f" ]] || { echo "caddy_front: $f is not a plain file" >&2; return 1; }
  o="$(stat -c %U "$project")"
  local py='import os,sys
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
import stat as S
if not S.S_ISREG(os.fstat(fd).st_mode): sys.exit("not a plain file")
with os.fdopen(fd,"rb") as fh: sys.stdout.buffer.write(fh.read(1<<20))'
  if [[ "$(id -u)" = 0 ]] && [[ -n "$o" ]] && [[ "$o" != root ]]; then
    runuser -u "$o" -- python3 -I -X "$LG_PYX_OTHER" -c "$py" "$f"
  else
    python3 -I -X "$LG_PYX" -c "$py" "$f"
  fi
}
# an internal installation's certificate: the first name it is for (a DNS name, else an IP address); Caddy offers it to
# visitors that send no name (an address typed in) and checks Looking Glass behind it under that name
cert_name() {
  local f="${1:-$project/data/tls/cert.pem}" san pem
  [[ -f "$f" ]] || return 1
  pem="$(read_data "$f")" || return 1
  san="$(printf '%s\n' "$pem" | openssl x509 -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr ',' '\n' | sed 's/^ *//')"
  # the name people use first (deploy/make_tls_cert.sh lists localhost and 127.0.0.1 first: only when nothing else)
  # (sed -n 1p reads to the end: head would close the pipe early, and under pipefail that can fail the whole function)
  { printf '%s\n' "$san" | sed -n 's/^DNS://p' | grep -vx 'localhost' || true
    printf '%s\n' "$san" | sed -n 's/^IP Address://p' | grep -vxE '127\..*|::1|0:0:0:0:0:0:0:1' || true
    printf '%s\n' "$san" | sed -n 's/^DNS://p'; printf '%s\n' "$san" | sed -n 's/^IP Address://p'; } | sed -n 1p
}
valid() {
  if [[ "$internal" = 1 ]]; then
    [[ -z "$domain" ]] || die "--internal and --domain: one or the other"
    [[ -n "$name" ]] || name="$(cert_name)" || true
    [[ "$name" =~ ^[A-Za-z0-9.:-]+$ ]] || die "no usable name in the certificate $project/data/tls/cert.pem (make it first: deploy/make_tls_cert.sh)"
  else
    [[ "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || die "not a domain name: $domain"
  fi
  [[ "$pport" =~ ^[0-9]+$ ]] && [ "$pport" -ge 1 ] && [ "$pport" -le 65535 ] || die "public port: $pport"
  [[ "$bport" =~ ^[0-9]+$ ]] && [ "$bport" -ge 1 ] && [ "$bport" -le 65535 ] || die "backend port: $bport"
  [[ "$pport" != "$bport" ]] || die "the public and the backend port must differ"
  [[ -z "$cab" ]] || [[ -f "$cab" ]] || die "CA bundle not found: $cab"
  [[ "$limit" =~ ^[0-9]+$ ]] && [ "$limit" -ge 10 ] && [ "$limit" -le 10000 ] || die "connection limit: 10 to 10000, not $limit"
}

render() {
  local trust="" site="https://$domain:$pport" sni="" back="$domain" tag=""
  [[ -n "$cab" ]] && trust=$'\n\t\t\ttls_trust_pool file '"$CERTS/ca-bundle.pem"
  if [[ "$internal" = 1 ]]; then
    # any name or address people use; the installation's own certificate is also what Looking Glass behind is checked
    # against (a self-signed certificate is its own authority)
    site="https://:$pport"; sni=$'\n\tdefault_sni '"$name"; back="$name"; tag=$'\n'"# internal: $name"
    [[ -n "$cab" ]] || trust=$'\n\t\t\ttls_trust_pool file '"$CERTS/cert.pem"
  fi
  cat <<EOF
$MARK$tag
{
	admin off
	auto_https off
	ocsp_stapling off$sni
	log {
		exclude http.log.access
	}
	# who asked for which page and how it went, under any host name, as Looking Glass's own request log (gunicorn.conf.py)
	# but also while it is down: no query string, no host address or account name out of a path, no header but the browser's name;
	# and one word of ours, "led" or "alone" (map below).
	# At most 10 files of 10 MiB and 30 days, so a flood cannot fill the disk
	log requests {
		include http.log.access
		output file $LOGS/requests.log {
			mode 0640
			roll_uncompressed
			roll_size 10MiB
			roll_keep 9
			roll_keep_for 720h
		}
		format filter {
			request>uri regexp "^(/api/(?:host|admin/users)/)[^?]*|\?.*\$" "\${1}"
			request>headers delete
			request>tls delete
			resp_headers delete
			user_id delete
			ua regexp "^(.{0,200}).*\$" "\${1}"
			tls_version regexp "^(.{0,20}).*\$" "\${1}"
			tls_cipher regexp "^(.{0,60}).*\$" "\${1}"
			tls_proto regexp "^(.{0,20}).*\$" "\${1}"
			wrap json
		}
	}
	# connections that ended before a request (a failed TLS start): Go's server says them at DEBUG only
	log tls_refused {
		include http.stdlib
		level DEBUG
		output file $LOGS/tls-refused.log {
			mode 0640
			roll_uncompressed
			roll_size 10MiB
			roll_keep 2
			roll_keep_for 720h
		}
		format json
	}
	servers {
		# http:// typed on the https port: sent to https:// on the same port (308), instead of Go's "Client sent
		# an HTTP request to an HTTPS server" (the user, 2026-12-11)
		listener_wrappers {
			http_redirect
			tls
		}
		protocols h1 h2
		timeouts {
			read_header 10s
			read_body 30s
			write 120s
			idle 2m
		}
	}
}

$site {
	tls $CERTS/cert.pem $CERTS/key.pem
	# every request goes into "requests" above; a log with an output of its own here would miss those under another host name
	log
	# one of two words, never what the visitor sent: "led" when the browser says how it came here (from another page, a mail or its
	# address bar), "alone" when nothing is said, as with a program that asks by itself. So nobody is locked for a picture put into a mail
	map {http.request.header.Sec-Fetch-Site}{http.request.header.Sec-Fetch-Dest}{http.request.header.Referer} {lg_came} {
		~. led
		default alone
	}
	log_append came {lg_came}
	# the browser's name for itself and how its connection was made, cut above: Caddy's own fields for them hold every header
	log_append ua {http.request.header.User-Agent}
	log_append tls_version {http.request.tls.version}
	log_append tls_cipher {http.request.tls.cipher_suite}
	log_append tls_proto {http.request.tls.proto}
	# no request larger than Looking Glass itself takes: its largest is 26 MB (Trace, insider.py BODY_LIMITS), so a
	# bigger body is refused here, before it reaches Looking Glass
	request_body {
		max_size $BODY_MAX
	}
	# no fingerprint: nothing in an answer names Caddy (anti-fingerprinting, like Looking Glass's own answers)
	header {
		-Server
		-Via
		-Alt-Svc
	}
	# compressed answers: only those Looking Glass marks as safe (Vary: Accept-Encoding; never a page or an answer
	# with the form token, response_compress.py) and not already encoded; it leaves the compressing to Caddy when
	# told so (header_up below)
	encode {
		zstd
		gzip 6
		minimum_length 1024
		match {
			header Vary *Accept-Encoding*
		}
	}
	reverse_proxy https://127.0.0.1:$bport {
		header_up Host {host}
		header_up X-LG-Front-Encode 1
		transport http {
			tls_server_name $back$trust
			# fewer connections to Looking Glass than its threads (gunicorn: 1 process, 8 threads), as a browser
			# allowed itself before Caddy (6): more requests wait in Caddy, not on Looking Glass. Unbounded, a burst
			# of a page's requests over HTTP/2 opened ~25 connections, and the ones not used at once each held a
			# thread, so new connections went unanswered for minutes (2026-11-26, two installations)
			max_conns_per_host $UPSTREAM_CONNS
			keepalive_idle_conns_per_host $UPSTREAM_CONNS
		}
	}
	# Caddy's own error answers (Looking Glass down or restarting) skip the rules above: the same, and a plain line
	handle_errors {
		header {
			-Server
			-Via
			-Alt-Svc
		}
		# Looking Glass not answering (stopped, refused at its start, restarting): one generic line. The reason is in
		# the journal and the administrators' bell, never on this public page (no product name, file, path, version or
		# unit name: anti-fingerprinting, like the signed-out pages)
		@down expression "{err.status_code} in [502, 503, 504]"
		respond @down "This service is not available just now; the administrator has been told." 503
		respond "{err.status_code} {err.status_text}" {err.status_code}
	}
}
EOF
}

copy_certs() {
  [[ -f "$project/data/tls/cert.pem" ]] && [[ -f "$project/data/tls/key.pem" ]] || die "no certificate in $project/data/tls (install it first: deploy/install_cert.py)"
  getent group caddy >/dev/null || die "the caddy group is missing (is Caddy installed?)"
  install -d -m 750 -o root -g caddy "$CERTS"
  # read as the installation's user without following a link (read_data), then written by root from a private copy
  local t f; t="$(mktemp -d)"; chmod 700 "$t"
  for f in cert.pem key.pem; do
    read_data "$project/data/tls/$f" > "$t/$f" || { rm -rf "$t"; die "data/tls/$f could not be read as a plain file (a link?): nothing copied"; }
    install -m 640 -o root -g caddy "$t/$f" "$CERTS/$f"
  done
  rm -rf "$t"
  [[ -n "$cab" ]] && [[ "$cab" != "$CERTS/ca-bundle.pem" ]] && install -m 640 -o root -g caddy "$cab" "$CERTS/ca-bundle.pem"
  return 0
}

# the fingerprints of the PRIMARY keys in a key file, space-separated (a subkey's own fingerprint is not listed: it belongs
# to its key). The file must hold exactly one key, the pinned one: apt trusts every key in a keyring, so a second key
# beside the pinned one would be trusted too (audit 2026-11-27: only the first fingerprint was read)
# (reads gpg --show-keys --with-colons on stdin)
key_fps() {
  awk -F: 'BEGIN {k = 1} /^(pub|sec)/ {k = 1; next} /^(sub|ssb)/ {k = 0; next} /^fpr/ {if (k) print $10; k = 0}' \
    | tr '\n' ' ' | sed 's/ $//'
}
install_caddy() {
  if command -v caddy >/dev/null && grep -qs "$REPO" "$LIST"; then echo "Caddy already installed from its repository: $(caddy version | head -1)"; return; fi
  local d; d="$(mktemp -d)"
  # the downloaded key goes with its folder on every way out (a failed download or dearmor left it behind)
  curl --proto '=https' --proto-redir '=https' -1sLf "$KEY_URL" -o "$d/key.asc" || { rm -rf "$d"; die "could not download Caddy's signing key"; }
  local fp; fp="$(gpg --show-keys --with-colons "$d/key.asc" 2>/dev/null | key_fps || true)"
  [[ "$fp" = "$KEY_FP" ]] || { rm -rf "$d"; die "Caddy's signing key has an unexpected fingerprint (${fp:-none}; expected exactly one key, $KEY_FP): not installed"; }
  gpg --dearmor < "$d/key.asc" > "$d/keyring.gpg" || { rm -rf "$d"; die "Caddy's signing key could not be converted (gpg --dearmor)"; }
  install -m 644 "$d/keyring.gpg" "$KEYRING" || { rm -rf "$d"; die "Caddy's signing key could not be installed as $KEYRING"; }
  rm -rf "$d"
  echo "deb [signed-by=$KEYRING] $REPO any-version main" > "$LIST"
  printf 'Package: caddy\nPin: origin dl.cloudsmith.io\nPin-Priority: 900\n' > "$PIN"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq -o Dir::Etc::sourcelist="$LIST" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy
  echo "Caddy installed from its signed repository: $(caddy version | head -1)"
}

# An older Caddy refuses today's settings, or takes them and leaves part of them out without a word (2.8 keeps the log closed to
# the Audit portal). setup, adopt and update then stop before they change anything; sync renews the certificate only
caddy_service() { [[ "$(systemctl show -p LoadState --value caddy 2>/dev/null || true)" != not-found ]]; }
caddy_program() {   # the program the caddy service starts, as systemd reports it; the one in the path only where there is no such service
  if caddy_service; then systemctl show -p ExecStart --value caddy 2>/dev/null | sed -n '1s/^{ path=\([^ ;]*\) ;.*/\1/p' || true
  else command -v caddy || true; fi
}
packaged() { [[ "$(dpkg-query -S "$1" 2>/dev/null)" == caddy:* ]]; }
caddy_version() {   # asked where this Caddy comes from: its package, else the program itself; nothing when that names no version
  local bin v
  bin="$(caddy_program)"; [[ -x "$bin" ]] || return 0
  if packaged "$bin"; then
    v="$(dpkg-query -W -f='${Version}' caddy 2>/dev/null || true)"
  else
    v="$("$bin" version 2>/dev/null | awk 'NR == 1 {sub(/^v/, "", $1); sub(/-/, "~", $1); print $1}' || true)"      # ~: dpkg's sign for "before"
  fi
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] && echo "$v"
  return 0
}
too_old() {   # why this Caddy is too old, in words; nothing when it is new enough. A version that cannot be read is too old
  local v; v="$(caddy_version)"
  [[ -n "$v" ]] && dpkg --compare-versions "$v" ge "$CADDY_MIN" && return 0
  echo "this Caddy (${v:-its version cannot be read}) is too old: Looking Glass needs $CADDY_MIN or newer"
}
new_enough() {   # for setup and adopt, before their first change
  local why
  # install_caddy brings the newest package where its repository is not set up yet: only a service that starts another program keeps its own
  if ! command -v caddy >/dev/null || ! grep -qs "$REPO" "$LIST"; then
    if ! caddy_service || packaged "$(caddy_program)"; then return 0; fi
  fi
  why="$(too_old)"
  [[ -z "$why" ]] || die "$why. Nothing was changed. Update it, then run this again: sudo apt update && sudo apt install --only-upgrade caddy"
}

package_default() {  # the sample Caddyfile the caddy package ships, unchanged (dpkg's own checksum of it)
  local want; want="$(dpkg-query -W -f='${Conffiles}\n' caddy 2>/dev/null | awk -v f="$CONF" '$1 == f {print $2}')"
  [[ -n "$want" ]] && [[ "$(md5sum < "$CONF" | cut -d' ' -f1)" = "$want" ]]
}

as_caddy() { ( umask 027; cd /; runuser -u caddy -- env HOME=/var/lib/caddy "$(caddy_program)" "$@" ); }
# the log's folder: Caddy writes, the installation's account reads (LG Activity, Visitors) through its own group, nobody
# else. A group that other accounts are in too is not given it: then only Caddy's account and root read the log
log_folder() {
  local owner gid others
  owner="$(stat -c %U "$project")"; gid="$(id -g "$owner")"
  others="$( { getent group "$gid" | cut -d: -f4 | tr ',' '\n'; getent passwd | awk -F: -v g="$gid" '$4 == g {print $1}'; } | grep -vxF -e "$owner" -e '' | head -1 || true)"
  [[ ! -L "$LOGS" ]] || die "$LOGS is a link: move it aside and run this again"
  if [[ "$owner" != root ]] && [[ -z "$others" ]]; then
    install -d -m 2750 -o caddy -g "$gid" "$LOGS"
    # also the files made while it was closed, or for another account: Caddy gives a new file the group of the one before.
    # Only where the kernel lets no account make a second name for a file of another's: Caddy's account writes this folder
    if [[ "$(cat /proc/sys/fs/protected_hardlinks 2>/dev/null)" != 1 ]]; then
      echo "note: log files made before stay closed to the Audit portal: fs.protected_hardlinks is not 1 on this system"; return
    fi
    find "$LOGS" -maxdepth 1 -type f -links 1 -name '*.log' -exec chgrp -h -- "$gid" {} + \
      || echo "note: not every file in $LOGS could be opened to the Audit portal: run this again"
    return
  fi
  install -d -m 0700 -o caddy -g caddy "$LOGS"; chmod g-s "$LOGS"
  echo "note: the Audit portal cannot show the visitors: $([[ "$owner" = root ]] && echo "the installation belongs to root" || echo "other accounts are in the group of $owner")"
}
write_hardening() { install -d -m 755 "$(dirname "$DROPIN")"; hardening > "$DROPIN"; chmod 644 "$DROPIN"; }
take_conf() {   # <file>: takes the Caddyfile's place, once Caddy has checked it
  # checked as Caddy's own account: the check opens the log files, and one made by root could not be written by Caddy
  chown root:caddy "$1"; chmod 640 "$1"
  as_caddy validate --config "$1" --adapter caddyfile >/dev/null 2>&1 || { as_caddy validate --config "$1" --adapter caddyfile || true; rm -f "$1"; die "Caddy refused the configuration"; }
  install -m 644 -o root -g root "$1" "$CONF"; rm -f "$1"
}
write_conf() {
  if [[ -s "$CONF" ]] && ! head -1 "$CONF" | grep -qF "$MARK" && package_default; then
    cp -p "$CONF" "$CONF.package-sample"; echo "the caddy package's sample Caddyfile kept as $CONF.package-sample"
  elif [[ -s "$CONF" ]] && ! head -1 "$CONF" | grep -qF "$MARK"; then
    die "$CONF exists and was not written by Looking Glass: not replaced. Put Looking Glass in it yourself (docs/INSTALLATION.md, B5) or move it aside."
  fi
  local tmp; tmp="$(mktemp)"; render > "$tmp"
  take_conf "$tmp"
}
rename_conf() {   # the settings as they are, with the certificate's new name in the three lines that carry it (sync, a Caddy too old)
  local tmp; tmp="$(mktemp)"
  sed -e "s|^\(# internal: \).*|\1$name|" -e "s|^\(	default_sni \).*|\1$name|" -e "s|^\(	*tls_server_name \).*|\1$name|" "$CONF" > "$tmp"
  take_conf "$tmp"
}

key_ok() {   # the repository key apt checks Caddy's packages with is still the one pinned above
  [[ -f "$KEYRING" ]] || die "Caddy's repository key ($KEYRING) is missing: run setup again"
  # exactly one key, the pinned one (key_fps: every primary key in it)
  local fp; fp="$(gpg --show-keys --with-colons "$KEYRING" 2>/dev/null | key_fps || true)"
  [[ "$fp" = "$KEY_FP" ]] || die "Caddy's repository key has an unexpected fingerprint (${fp:-none}, expected exactly one key, $KEY_FP): nothing updated"
}

auto_updates() {   # Ubuntu's automatic updates, which install Caddy's updates by themselves (the 52looking-glass-caddy file)
  if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
    echo "installing Ubuntu's automatic updates (unattended-upgrades), so Caddy's updates install by themselves"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades \
      || echo "WARNING: unattended-upgrades could not be installed: update Caddy with deploy/caddy_front.sh update"
  fi
  local on; on="$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/\1/p' | tail -1)"
  # an administrator who switched them off is not overruled: said plainly, with what to do instead
  if [[ -z "$on" ]] || [[ "$on" = 0 ]]; then
    echo "WARNING: Ubuntu's automatic updates are switched off here, so Caddy's updates do not install by themselves."
    echo "         Switch them on (sudo dpkg-reconfigure -plow unattended-upgrades) or run deploy/caddy_front.sh update regularly."
    return 1
  fi
  echo "Caddy's updates install by themselves (Ubuntu's automatic updates are on)"
}

versions() {   # "installed candidate" ("none" when apt does not know one)
  local inst cand
  inst="$(dpkg-query -W -f='${Version}' caddy 2>/dev/null || true)"
  cand="$(LANGUAGE=C LC_ALL=C apt-cache policy caddy 2>/dev/null | awk '/Candidate:/ {print $2; exit}')"
  [[ "$cand" = "(none)" ]] && cand=""
  echo "${inst:-none} ${cand:-none}"
}

check_front() {
  local ca=() host="$domain"
  [[ -n "$cab" ]] && ca=(--cacert "$cab")
  if [[ "$internal" = 1 ]]; then host="$name"; [[ -n "$cab" ]] || ca=(--cacert "$CERTS/cert.pem"); fi
  local h="$host"; [[ "$h" == *:* ]] && h="[$h]"           # an IPv6 address in a URL
  for _ in $(seq 1 20); do
    # by the certificate's own name, connected to this computer (also before DNS points there); the certificate checked
    # 200, no other answer: Looking Glass is up and took the caller for this computer (any other is sent to the sign-in)
    [[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "${ca[@]}" --connect-to "$host:$pport:127.0.0.1:$pport" "https://$h:$pport/healthz" 2>/dev/null || true)" = 200 ]] \
      && { echo "https://$h:$pport answers through Caddy"; return 0; }
    sleep 1
  done
  die "https://$h:$pport does not answer through Caddy (journalctl -u caddy)"
}

# an earlier setup's site, read back from the Caddyfile Looking Glass wrote (for update and sync)
read_site() {
  if grep -q '^# internal: ' "$CONF"; then
    internal=1; name="$(sed -n 's/^# internal: //p' "$CONF" | head -1)"; pport="$(sed -n 's#^https://:\([0-9]*\) {#\1#p' "$CONF")"
  else
    domain="$(sed -n 's#^https://\([^:]*\):\([0-9]*\) {#\1#p' "$CONF")"; pport="$(sed -n 's#^https://[^:]*:\([0-9]*\) {#\1#p' "$CONF")"
  fi
  # the port Looking Glass listens on behind Caddy: sync and update write the Caddyfile again with it
  bport="$(sed -n 's#.*reverse_proxy https://127\.0\.0\.1:\([0-9]*\) {#\1#p' "$CONF" | head -1)"
  [[ -f "$CERTS/ca-bundle.pem" ]] && cab="$CERTS/ca-bundle.pem"
  return 0
}

# What setup, sync and update change, kept first and put back if a step fails (2026-11-26 production check: a failed
# step left a new Caddyfile without its hardening drop-in or firewall, which Caddy would have started with at the next
# boot, and a copy of the private key in $CERTS). Run as a plain command, never after || or in an if: bash ignores
# set -e inside those, so a failed step would carry on. STEP_RC holds the step's exit code.
OURS=("$CONF" "$CONF.package-sample" "$CERTS" "$DROPIN" "$NFT_DROPIN" "$AUTOUPD")
STEP_RC=0
drop_logs() {   # after a refused step. <1: the folder was there before the step>: only one made by it, with no line in any file, goes
  [[ -e "$LOGS" ]] || return 0
  if [[ "$1" = 1 ]]; then echo "$LOGS was there before: it stays" >&2; return 0; fi
  if [[ ! -L "$LOGS" ]] && [[ -z "$(find "$LOGS" -mindepth 1 ! \( -type f -empty \) -print -quit)" ]]; then
    find "$LOGS" -mindepth 1 -maxdepth 1 -type f -empty -delete || true
    if rmdir "$LOGS" 2>/dev/null; then return 0; fi
  fi
  echo "$LOGS is not empty: it stays" >&2
}
in_step() {
  local snap was f had=0
  [[ ! -e "$LOGS" ]] && [[ ! -L "$LOGS" ]] || had=1
  was="$(systemctl is-active caddy 2>/dev/null || true)"
  snap="$(mktemp -d)"
  for f in "${OURS[@]}"; do
    if [[ -e "$f" ]]; then mkdir -p "$snap$(dirname "$f")"; cp -a "$f" "$snap$f"; fi
  done
  STEP_RC=0
  ( LG_IN_STEP=1; "$@" ) &
  wait "$!" || STEP_RC=$?
  if [[ "$STEP_RC" != 0 ]]; then
    echo "== putting Caddy's files back as they were" >&2
    for f in "${OURS[@]}"; do
      rm -rf "$f"
      if [[ -e "$snap$f" ]]; then cp -a "$snap$f" "$f"; fi
    done
    rmdir "$(dirname "$DROPIN")" "$(dirname "$NFT_DROPIN")" 2>/dev/null || true
    [[ -e "$CERTS/firewall.nft" ]] || nft delete table inet lg_caddy 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
    if [[ "$was" = active ]]; then systemctl restart caddy 2>/dev/null || true; else systemctl stop caddy 2>/dev/null || true; fi
    drop_logs "$had"
  fi
  rm -rf "$snap"
  return 0
}

write_autoupd() {   # Caddy's repository in Ubuntu's automatic updates (setup; update writes it again when it is missing)
  printf '%s\n' "// Managed by Looking Glass (deploy/caddy_front.sh): Caddy faces the internet, so its security updates install by themselves." \
    'Unattended-Upgrade::Origins-Pattern { "origin=cloudsmith/caddy/stable"; };' > "$AUTOUPD"
  chmod 644 "$AUTOUPD"
}

do_setup() {   # setup's steps, also adopt's (one place)
    install_caddy
    command -v nft >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables
    copy_certs
    log_folder
    write_conf
    firewall > "$CERTS/firewall.nft"; chown root:root "$CERTS/firewall.nft"; chmod 600 "$CERTS/firewall.nft"
    nft -c -f "$CERTS/firewall.nft" || die "nftables refused the firewall rules"
    write_hardening
    install -d -m 755 "$(dirname "$NFT_DROPIN")"
    printf '%s\n' "# Managed by Looking Glass (deploy/caddy_front.sh): Caddy's firewall table again after nftables (re)loads." \
      "[Service]" "ExecStartPost=-/usr/sbin/nft -f $CERTS/firewall.nft" "ExecReload=-/usr/sbin/nft -f $CERTS/firewall.nft" > "$NFT_DROPIN"
    chmod 644 "$NFT_DROPIN"
    write_autoupd
    systemctl daemon-reload
    systemctl enable caddy >/dev/null 2>&1 || true
    systemctl restart caddy
    check_front
    auto_updates || true
}

# ---- adopt: Caddy in front of an installation that is already running (the user, 2026-11-25)
env_get() {   # the last KEY= line of the platform's .env, without quotes
  sed -n "s/^$1=//p" "$project/.env" 2>/dev/null | tail -1 | tr -d "\"'" | tr -d '\r'
}
env_set() {   # KEY=value in the platform's .env (changed in place, or added), as its owner: owner and mode kept
  local f="$project/.env"
  if grep -qE "^$1=" "$f"; then as_owner sed -i "s|^$1=.*|$1=$2|" "$f"; else printf '\n%s=%s\n' "$1" "$2" | as_owner tee -a "$f" >/dev/null; fi
}
port_free() { ! ss -Hltn "( sport = :$1 )" 2>/dev/null | grep -q .; }
# ACCESS_MODE as Looking Glass itself reads it (security.access_mode, .env read by python-dotenv): one rule, so an inline
# comment, spaces or an unknown value mean here what they mean to the service (2026-11-26 review: they did not)
platform_access_mode() {   # as the owner: root does not load the installation's modules
  as_owner "$project/.venv/bin/python" -I -X "$LG_PYX_OTHER" - "$project" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
from dotenv import dotenv_values
vals = dotenv_values(os.path.join(sys.argv[1], ".env"))
for k in ("ACCESS_MODE", "VIEWER_NETWORKS"):
    os.environ.pop(k, None)
    if vals.get(k) is not None:
        os.environ[k] = vals[k]
import security
print(security.access_mode())
PY
}
as_owner() { runuser -u "$owner" -- "$@"; }
audit_entry() {   # the change in the audit log, the chain the service writes, written as the service's own user
  as_owner "$project/.venv/bin/python" -I -X "$LG_PYX_OTHER" - "$project" "$1" "$2" <<'PY'
import os, sys, time
sys.path.insert(0, sys.argv[1])
import audit_chain
audit_chain.Chain(os.path.join(sys.argv[1], "data", "audit.log")).append(
    {"t": round(time.time(), 3), "event": sys.argv[2], "user": "caddy_front.sh adopt", "target": "", "detail": sys.argv[3]})
PY
}
audit_note() {   # the entry; without it adopt goes on, and says why: the last line of what Python said
  local said
  said="$(audit_entry "$@" 2>&1)" || echo "note: could not write the audit log entry: ${said##*$'\n'}"
}

adopt() {
  need_root
  [[ -f "$project/.env" ]] || die "no .env in $project: is this the platform folder? (--project DIR)"
  owner="$(stat -c %U "$project")"
  [[ "$owner" != root ]] || die "$project belongs to root: Looking Glass runs as an ordinary user (docs/INSTALLATION.md)"
  local svc unit bind mode iss subj
  svc="$(env_get LG_SERVICE)"
  if [[ -z "$svc" ]]; then
    # no LG_SERVICE in .env (installations from before deploy/install.sh wrote it): the service that runs this folder
    # (its WorkingDirectory), whatever its name; looking-glass when none says so
    local u wd
    for u in $(systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | awk '{print $1}'); do
      # the web service only (it runs gunicorn): the helper jobs run in the same folder too (looking-glass-unusual,
      # -connectors, -update), and the first of them was once taken for it (2026-11-26, a server without LG_SERVICE)
      case "$(systemctl show -p ExecStart --value "$u" 2>/dev/null || true)" in *gunicorn*) ;; *) continue ;; esac
      wd="$(systemctl show -p WorkingDirectory --value "$u" 2>/dev/null || true)"
      [[ -n "$wd" ]] && [[ "$(realpath -m "$wd")" = "$(realpath -m "$project")" ]] && { svc="${u%.service}"; break; }
    done
    svc="${svc:-looking-glass}"
  fi
  unit="/etc/systemd/system/$svc.service"
  [[ -f "$unit" ]] || die "the service $svc is not installed here ($unit): nothing to put Caddy in front of"
  if head -1 "$CONF" 2>/dev/null | grep -qF "$MARK"; then
    echo "Caddy is already in front of Looking Glass here:"; "$0" status --project "$project"; return 0
  fi
  if [[ -s "$CONF" ]] && ! package_default 2>/dev/null; then
    die "$CONF exists and was not written by Looking Glass: not replaced. Put Looking Glass in it yourself (docs/INSTALLATION.md, B5) or move it aside."
  fi
  # the address the service listens on, as gunicorn takes it: --bind A, --bind=A, -b A, -bA. From what systemd runs,
  # else the unit file itself. No match is said in words, never a silent stop (2026-11-26)
  # an option only where an option can stand (after a space): "-b" inside a path such as /srv/lg-backup/... is not one
  # (2026-11-26: the adopt run test's temporary folder /tmp/lg-adopt-b... was read as "-b ...")
  bind_of() { grep -oE -- '(^|[ ])(--bind[= ]|-b ?)[^ ;"]+' | head -1 | sed -E 's/^[ ]?(--bind[= ]|-b ?)//'; }
  bind="$(systemctl show -p ExecStart --value "$svc" 2>/dev/null | bind_of || true)"
  [[ -n "$bind" ]] || bind="$(grep -E '^ExecStart=' "$unit" 2>/dev/null | bind_of || true)"
  [[ -n "$bind" ]] || die "could not read the address $svc listens on: its ExecStart (in $unit) names no --bind or -b. Show it with: systemctl show -p ExecStart --value $svc"
  case "$bind" in *:[0-9]*) ;; *) die "the address $svc listens on is '$bind', not HOST:PORT (a socket or a config file?): put Caddy in front by hand (docs/INSTALLATION.md, B5)";; esac
  pport="${bind##*:}"
  mode="$(platform_access_mode 2>&1 || true)"; mode="${mode##*$'\n'}"      # the last line: the mode, else why there is none
  case "$mode" in local|private|public) ;; *)
    die "could not read ACCESS_MODE the way Looking Glass does ($project/.venv/bin/python with security.py): nothing changed. It said: ${mode:-nothing}" ;; esac
  if [[ "$mode" = local ]]; then
    die "ACCESS_MODE is local: only this computer reaches Looking Glass, so nothing faces the network and Caddy is not needed"
  fi
  # the certificate: an internal installation makes its own when it has none; a public one needs its domain's
  if [[ "$mode" = public ]]; then
    [[ -f "$project/data/tls/cert.pem" ]] || die "a public installation needs a certificate for its domain first: manage/install_cert.sh (docs/INSTALLATION.md, B4a)"
    local pem; pem="$(read_data "$project/data/tls/cert.pem")" || die "the certificate $project/data/tls/cert.pem could not be read as a plain file"
    iss="$(printf '%s\n' "$pem" | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer= *//')"
    subj="$(printf '%s\n' "$pem" | openssl x509 -noout -subject 2>/dev/null | sed 's/^subject= *//')"
    if [[ -n "$iss" ]] && [[ "$iss" = "$subj" ]]; then
      die "a public installation needs a certificate for its domain, not a self-signed one: manage/install_cert.sh (docs/INSTALLATION.md, B4a)"
    fi
    domain="$(printf '%s\n' "$pem" | openssl x509 -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr ',' '\n' | sed -n 's/^ *DNS://p' | head -1 | tr 'A-Z' 'a-z')"
    [[ -n "$domain" ]] || die "no domain name in the certificate $project/data/tls/cert.pem"
    internal=0
  else
    internal=1
  fi
  bport=""
  for q in $(seq 5000 5099); do [[ "$q" = "$pport" ]] && continue; port_free "$q" && { bport="$q"; break; }; done
  [[ -n "$bport" ]] || die "no free port between 5000 and 5099 for Looking Glass behind Caddy"
  # everything that can be checked is checked BEFORE anything changes (2026-11-26 review: a wildcard certificate's
  # '*.example.org' passed until after Looking Glass had been moved, then stopped with nothing put back). An internal
  # installation's name is checked here when it has its certificate, else right after making it.
  [[ "$internal" = 1 ]] && [[ -f "$project/data/tls/cert.pem" ]] && { name="$(cert_name || true)"; }
  ( [[ "$internal" = 1 ]] && [[ ! -f "$project/data/tls/cert.pem" ]] && name="pending.certificate"; valid ) \
    || die "nothing was changed"
  table_guard; new_enough
  local site="the address people use now (port $pport)"
  [[ "$internal" = 0 ]] && site="https://$domain:$pport"
  cat <<EOF

Caddy in front of this installation ($project, service $svc, ACCESS_MODE=$mode):
  now:    Looking Glass itself answers the network on $bind
  after:  Caddy answers on port $pport, for $site; Looking Glass listens on 127.0.0.1:$bport only
          ($( [[ "$internal" = 1 ]] && echo "its own certificate$( [[ -f "$project/data/tls/cert.pem" ]] || echo ", made now (deploy/make_tls_cert.sh)")" || echo "the certificate for $domain"))
  .env:   TRUST_PROXY=1 and LG_PORT=$bport; nothing else changes (accounts, settings and data stay)
  kept:   a copy of the service file and .env in backups/; if a step fails, everything is put back
  needs:  Caddy from its signed repository (the internet), and port $pport open in the firewall as today
EOF
  if [[ "$yes" != 1 ]]; then
    [[ -t 0 ]] || die "not asked on a terminal: run it again with --yes to go ahead (nothing changed)"
    read -r -p "Go ahead? Type yes: " ans; [[ "$ans" = yes ]] || { echo "Nothing changed."; return 1; }
  fi
  local keep grp; keep="$project/backups/caddy-adopt-$(date +%Y%m%d-%H%M%S)"; grp="$(id -gn "$owner")"
  # backups/ belongs to the service's user, as manage/backup.sh and the updates expect (never made by root here)
  [[ -d "$project/backups" ]] || install -d -m 700 -o "$owner" -g "$grp" "$project/backups"
  install -d -m 700 -o "$owner" -g "$grp" "$keep"
  cp -p "$unit" "$keep/$svc.service"; cp -p "$project/.env" "$keep/env"
  echo "copies kept in $keep"
  local made_cert=0
  rollback() {
    echo "== putting everything back as it was"
    install -m 644 "$keep/$svc.service" "$unit"; cp -p "$keep/env" "$project/.env"
    # a certificate adopt made goes too: with it, the service would serve HTTPS on a port people used without (review)
    if [[ "$made_cert" = 1 ]]; then
      as_owner mkdir -p "$keep/made-certificate" && as_owner mv -f "$project/data/tls/cert.pem" "$project/data/tls/key.pem" "$keep/made-certificate/" 2>/dev/null \
        && echo "the certificate adopt made is moved to $keep/made-certificate"
    fi
    if head -1 "$CONF" 2>/dev/null | grep -qF "$MARK"; then "$0" remove --project "$project" >/dev/null 2>&1 || true; fi
    systemctl daemon-reload; systemctl restart "$svc" || true
    audit_note caddy_adopt_failed "Caddy in front: stopped at a step, everything put back ($1)"
    die "stopped: $1. Everything is as before; nothing else was changed (copies in $keep)"
  }
  if [[ "$internal" = 1 ]] && [[ ! -f "$project/data/tls/cert.pem" ]]; then
    echo "== making this installation's certificate"
    made_cert=1
    # exit 3: the certificate is made but Caddy could not be handed it yet: this setup hands it over right after
    (cd "$project" && as_owner deploy/make_tls_cert.sh) || [[ $? = 3 ]] || rollback "the certificate could not be made"
    name="$(cert_name || true)"
    ( valid ) || rollback "the certificate just made has no usable name"
  fi
  echo "== Looking Glass to 127.0.0.1:$bport (behind Caddy)"
  local tmp; tmp="$(mktemp)"
  # rendered as the installation's user (service_unit.py refuses root, 2026-12-01); its text written to the file here
  # (root's own temporary file), then installed by root below as before (staging 3: adopt stopped at this step)
  as_owner python3 -X "$LG_PYX" "$project/deploy/service_unit.py" render --user "$owner" --project "$project" --bind "127.0.0.1:$bport" > "$tmp" \
    || { rm -f "$tmp"; rollback "the service file could not be written"; }
  # every step from here on is put back if it fails (review 2026-11-26: these three stopped with nothing put back)
  install -m 644 "$tmp" "$unit" || { rm -f "$tmp"; rollback "the service file could not be installed"; }
  rm -f "$tmp"
  { env_set TRUST_PROXY 1 && env_set LG_PORT "$bport"; } || rollback "the platform's .env could not be changed"
  systemctl daemon-reload || rollback "systemd could not read the new service file"
  systemctl restart "$svc" || rollback "the service did not restart"
  local up=0
  for _ in $(seq 1 90); do curl -sfk --max-time 5 "https://127.0.0.1:$bport/healthz" >/dev/null 2>&1 && { up=1; break; }; sleep 1; done
  [[ "$up" = 1 ]] || rollback "Looking Glass did not answer on 127.0.0.1:$bport (journalctl -u $svc)"
  echo "Looking Glass answers on 127.0.0.1:$bport"
  echo "== Caddy in front on port $pport"
  # the checks only (tests on a test system): a failure at the Caddy step on purpose, to prove everything is put back.
  # sudo clears the environment, so it is set only by someone who may run this as root anyway.
  [[ "${LG_ADOPT_FAIL_STEP:-}" = caddy ]] && rollback "a failure at the Caddy step on purpose (LG_ADOPT_FAIL_STEP, the checks)"
  # set up Caddy in its own process, then wait for it: bash ignores set -e (and the ERR trap) inside anything whose
  # result is tested with || or if, so "( do_setup ) || rollback" carried on past a failed step and said DONE
  # (review 2026-11-26). In its own process (in_step), the steps stop at the first failure, and what they wrote goes.
  in_step do_setup
  [[ "$STEP_RC" = 0 ]] || rollback "Caddy could not be set up (the step above; journalctl -u caddy)"
  audit_note caddy_adopted "Caddy in front on port $pport; Looking Glass on 127.0.0.1:$bport (ACCESS_MODE=$mode)"
  echo
  echo "DONE: Caddy answers on port $pport; Looking Glass listens on 127.0.0.1:$bport only."
  if [[ "$made_cert" = 1 ]]; then
    echo "It had no certificate, so one was made now (self-signed): people use the same name or address and port, now with https://,"
    echo "and each browser asks once to trust the new certificate (docs/INSTALLATION.md, B4)."
  elif [[ "$internal" = 1 ]]; then
    echo "People use the same address as before. The certificate is the same one, so screens that already trust it go on trusting it."
  else
    echo "People use the same address as before."
  fi
  echo "The administrators' daily reminder stops. To undo: sudo install -m 644 $keep/$svc.service $unit, copy $keep/env back to .env,"
  echo "  sudo deploy/caddy_front.sh remove, then sudo systemctl daemon-reload && sudo systemctl restart $svc"
}

case "$cmd" in
  render) valid; render ;;
  hardening) hardening ;;
  firewall) valid; firewall ;;
  setup)
    need_root; valid; table_guard; new_enough
    in_step do_setup
    [[ "$STEP_RC" = 0 ]] || die "Caddy could not be set up (the step above): its files are put back as they were" ;;
  adopt) adopt ;;
  trust-proxy)
    need_root
    [[ -f "$project/.env" ]] && [[ ! -L "$project/.env" ]] || die "no .env of its own in $project (missing, or a link): TRUST_PROXY not set"
    owner="$(stat -c %U "$project")"
    [[ "$owner" != root ]] || die "$project belongs to root: Looking Glass runs as an ordinary user (docs/INSTALLATION.md)"
    env_set TRUST_PROXY 1
    [[ "$(env_get TRUST_PROXY)" = 1 ]] || die "TRUST_PROXY=1 could not be written into $project/.env"
    echo "TRUST_PROXY=1 is set in $project/.env" ;;
  update)
    # Caddy only, from its signed repository, after checking the key; our Caddyfile, certificate copy, hardening and
    # firewall stay (--force-confold keeps the Caddyfile: Ubuntu's automatic updates skip a package whose shipped
    # configuration file changed, so this is also the way through when that happens)
    need_root
    head -1 "$CONF" 2>/dev/null | grep -qF "$MARK" || die "Caddy is not set up by Looking Glass here: nothing to update"
    command -v caddy >/dev/null || die "Caddy is not installed: run setup"
    read_site; table_guard      # before the package changes: its upgrade may restart Caddy, which loads our table
    key_ok
    before="$(dpkg-query -W -f='${Version}' caddy)"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq -o Dir::Etc::sourcelist="$LIST" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --only-upgrade -o Dpkg::Options::=--force-confold caddy
    after="$(dpkg-query -W -f='${Version}' caddy)"
    why="$(too_old)"
    [[ -z "$why" ]] || die "$why, and its repository brought no such version (apt-cache policy caddy). Its settings were not changed"
    head -1 "$CONF" | grep -qF "$MARK" || die "$CONF was replaced during the update: run setup again"
    [[ -f "$DROPIN" ]] || die "the hardening drop-in $DROPIN is gone: run setup again"
    read_site; valid
    # the Caddyfile written again as this version of Looking Glass writes it (an installation set up before it gets
    # what came since: the cap on Caddy's connections to Looking Glass, tls_trust_pool); put back if a step fails
    update_steps() {
      local old; old="$(cat "$CONF" "$DROPIN")"
      log_folder
      write_conf
      write_hardening
      # status says "automatic updates: OFF ... run update" when this file is missing (an installation set up before
      # it existed): update is then what puts it there (2026-11-26: it did not, so following the advice changed nothing)
      [[ -f "$AUTOUPD" ]] || write_autoupd
      if [[ "$before" != "$after" ]] || [[ "$old" != "$(cat "$CONF" "$DROPIN")" ]]; then systemctl daemon-reload; systemctl restart caddy; fi
      check_front
    }
    in_step update_steps
    [[ "$STEP_RC" = 0 ]] || die "Caddy does not answer as it should after the update: its Caddyfile is put back as it was (journalctl -u caddy)"
    if [[ "$before" = "$after" ]]; then echo "Caddy $after is the newest version in its repository"; else echo "Caddy updated: $before -> $after"; fi
    echo "Caddy keeps its log in $LOGS"
    auto_updates || true ;;
  sync)
    need_root
    head -1 "$CONF" 2>/dev/null | grep -qF "$MARK" || die "Caddy is not set up by Looking Glass here: nothing to copy"
    read_site; valid; table_guard
    sync_steps() {
      local before="$name" why
      copy_certs
      if [[ "$internal" = 1 ]]; then
        # a self-signed certificate made again (a new address): its first name may have changed, so the Caddyfile is too
        name="$(cert_name "$CERTS/cert.pem")" || die "no usable name in the new certificate"
        valid
      fi
      why="$(too_old)"
      if [[ -n "$why" ]]; then
        echo "WARNING: $why. Only the certificate is renewed; its settings wait for a newer Caddy: sudo deploy/caddy_front.sh update" >&2
        [[ "$name" = "$before" ]] || rename_conf
      else
        # the Caddyfile written again (also for a domain): a renewal brings what this version writes (the connection cap)
        log_folder
        write_conf
        write_hardening; systemctl daemon-reload
      fi
      systemctl restart caddy
      check_front
    }
    in_step sync_steps
    [[ "$STEP_RC" = 0 ]] || die "the new certificate did not work through Caddy: Caddy's copy and its Caddyfile are put back as they were" ;;
  status)
    if head -1 "$CONF" 2>/dev/null | grep -qF "$MARK"; then
      echo "Caddy in front: $(sed -n 's#^\(https://[^ ]*\) {#\1#p' "$CONF") -> $(sed -n 's#.*reverse_proxy \(https://[^ ]*\) {#\1#p' "$CONF"), service $(systemctl is-active caddy 2>/dev/null || true)"
      read -r inst cand <<< "$(versions)"
      if [[ "$cand" != none ]] && [[ "$inst" != "$cand" ]] && dpkg --compare-versions "$inst" lt "$cand" 2>/dev/null; then
        echo "Caddy $inst installed, $cand available: sudo deploy/caddy_front.sh update"
      else echo "Caddy $inst installed (the newest apt knows of)"; fi
      on="$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/\1/p' | tail -1)"
      if [[ -n "$on" ]] && [[ "$on" != 0 ]] && [[ -f "$AUTOUPD" ]]; then echo "automatic updates: on"
      else echo "automatic updates: OFF for Caddy (sudo deploy/caddy_front.sh update, or switch them on)"; fi
      if ! grep -q '^	log_append ' "$CONF"; then echo "Caddy's log: without browsers' names and TLS details (sudo deploy/caddy_front.sh update)"
      elif ! grep -q '^	log_append came ' "$CONF"; then echo "Caddy's log: without the word on how a visitor came (sudo deploy/caddy_front.sh update)"; fi
    else echo "no Caddy set up by Looking Glass here"; fi ;;
  remove)
    need_root
    if head -1 "$CONF" 2>/dev/null | grep -qF "$MARK"; then
      read_site; table_guard
      systemctl stop caddy 2>/dev/null || true; systemctl disable caddy >/dev/null 2>&1 || true
      nft delete table inet lg_caddy 2>/dev/null || true
      rm -f "$CONF"; rm -rf "$CERTS"; rm -f "$DROPIN" "$NFT_DROPIN"; rmdir "$(dirname "$DROPIN")" "$(dirname "$NFT_DROPIN")" 2>/dev/null || true
      systemctl daemon-reload   # $AUTOUPD stays: the caddy package stays, so its security updates go on
      [[ -f "$CONF.package-sample" ]] && mv "$CONF.package-sample" "$CONF"
      echo "Looking Glass's Caddy configuration and certificate copy removed (the caddy package stays: sudo apt purge caddy)"
      [[ ! -d "$LOGS" ]] || echo "Caddy's request log stays in $LOGS (visitors' addresses): delete it when you no longer need it"
    else echo "no Caddy set up by Looking Glass here: nothing removed"; fi ;;
  table-owner)
    if why="$(table_owner "$pport")"; then echo "no table inet lg_caddy, or this installation's (port $pport)"; else echo "$why"; exit 1; fi ;;
  # the whole header, the commands included (it stopped mid-sentence before them, 2026-11-26)
  *) [[ -n "$cmd" ]] && echo "caddy_front: unknown command: $cmd" >&2
     sed -n '4,/^set -Eeuo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
