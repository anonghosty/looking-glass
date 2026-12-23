# Installing Looking Glass

## The easy way: the guided installer

![The guided installer](media/screens/95-guided-installer.png)

On Windows, do [A1](#a1-wsl-with-systemd-and-mirrored-networking) first, then use the Ubuntu window. On Ubuntu, use a
terminal, as the ordinary user who will run Looking Glass (not root).

1. **Bring Ubuntu up to date**, so the installer does not wait for Ubuntu's own updates:
   ```bash
   sudo apt update && sudo apt upgrade -y
   [ -f /var/run/reboot-required ] && echo "Restart the computer now, then continue" || echo "Up to date"
   ```
   If it says to restart, do so (on WSL: `wsl --shutdown` in PowerShell, then open Ubuntu again).
2. **Install git and get the code:**
   ```bash
   sudo apt install -y git
   git clone https://github.com/anonghosty/looking-glass.git
   cd looking-glass
   ```
3. **Run the installer:** `./install.sh` (`./install.sh --text` for plain prompts instead of windows). It checks every
   answer (mailbox login, tokens, MongoDB, ports), installs both parts and runs the checks.
   - **Back** returns to the previous question, answers kept (text mode: `<`). **Esc** stops. Passwords are never
     written down, so a password question comes back empty.
   - **Who may open it:** *this computer only*, *this computer and chosen networks* (*any computer on our internal
     network*: every private address, never the internet; or the addresses and ranges you list), or *anyone*
     (internet-facing, HTTPS required). The list refuses `0.0.0.0` (lets nobody in) and `0.0.0.0/0` (the whole internet).
   - **The port:** any free port except those browsers block (6000 among them: *ERR_UNSAFE_PORT*).
   - **Ubuntu's automatic updates** may hold the package manager; after 10 minutes without progress it asks: keep
     waiting, stop the update for now, or stop the installation.
   - **Network names** (optional, No by default): only AS numbers are sent, to PeeringDB and RIPEstat. Without them demo
     mode shows "Unlisted network"; later: `platform/manage/asn_registry.py 7` or Settings → Identify networks.
   - **Malware name lists** (optional, Yes by default): [Malware name lists](#malware-name-lists-misp-galaxy-and-mitre-attck).
   - **Sign-up on the sign-in page:** *No* (default, recommended): only people an administrator invites (Admin → Users
     → Add a person). *Yes*: anyone who reaches the page can ask for an account, which waits for approval. The first
     administrator always uses the setup code.
   - **Passwords and keys** cannot contain `'` or a line break, and no answer can contain `${` (the platform and the
     pipeline would read it differently). Change such an existing MongoDB or mailbox password where it is set first.
4. **Open the address it shows** and create the first administrator ([A6](#a6-the-first-administrator-security)).

![The guided installer while it installs](media/screens/96-guided-installer-progress.png)

The **Details** box shows the newest log lines; the whole log is in `install-logs/` (`./install.sh --no-animation`: no
logo movement). Later updates: [Updating](#updating); a `git pull` on its own is not enough.

**MongoDB already there?** The installer uses it as it is (shown with version, port, state, login): its configuration
is never rewritten, a stopped one is started if you agree, and you give one of its administrator accounts. One without
login is accepted with a warning (turn on `authorization`), one in Docker too. Rows already loaded are skipped. Run
again, the installer keeps MongoDB's port, data and account: an empty MongoDB password is taken from `database/.env`
(it stops if there is none).

Looking Glass has two parts, installed in this order: **the Shadowserver database pipeline** (`../database`, loads your
report e-mails into MongoDB daily: [../../database/README.md](../database/README.md)), then **the platform** (this
folder, which reads that database). Two setups use the same code: **A. Windows with WSL 2** (an analyst's PC) and
**B. Ubuntu Desktop or Server** (recommended for a permanent, shared installation).

`<your port>` is the port you chose (installer question or `deploy/install.sh --port`), kept in `.env` as `LG_PORT`.
Steps marked **(security)** are hardening, required on every installation ([../docs/SECURITY.md](SECURITY.md)).

---

## What you need

The installer, `deploy/install.sh`, the pipeline's `deploy.sh` and `deploy/update_libraries.sh` check the first three
rows first and refuse anything else, naming what failed (on its own: `python3 platform/deploy/safe_libraries.py check-machine`).

| | |
|---|---|
| Operating system | **Ubuntu 24.04 or later** only (`/etc/os-release`), Desktop or Server, with systemd, on the computer, in a virtual machine or on WSL 2 (Windows 10/11). Debian and Ubuntu-based systems are refused |
| Python | **3.12, 3.13 or 3.14**, with `venv` (Ubuntu's `python3`) |
| Processor | **x86_64** (Intel, AMD; with AVX when MongoDB runs on this computer) or **aarch64** (64-bit ARM) |
| A computer of its own | with no other users |
| Countries | every country and territory (ISO 3166-1); regions maps for about 200, the rest drawn as one area |
| MongoDB | 6 or newer, authentication on, filled by the pipeline |
| Shadowserver | your CSIRT's free reports (https://www.shadowserver.org/what-we-do/network-reporting/) by mail, or with your Shadowserver API key |
| Mapbox | a free account and a public token (`pk.…`): https://account.mapbox.com |
| Malpedia (optional) | an API token, for the "Look up" buttons |
| Name sources | MISP Galaxy, MITRE ATT&CK and MITRE CTID's KEV mappings, no account: about 60 MB fetched, 6 MB kept, refreshed weekly; skipped without internet |
| Memory / disk | **Minimum: 6 GB RAM** ([How much memory](#how-much-memory)). Disk: about 70 MB of code (45 MB with `git clone --depth 1`), 115 MB of Python environments, plus MongoDB's reports |

## How much memory

**Minimum: 6 GB RAM** (up to about 50,000 records a day). Looking Glass is **one process with 8 threads**
(`gunicorn --workers 1 --threads 8`) shared by every user, holding the report day, the day before and the Executive
portal's 7-day baseline once (more workers would each hold a copy). What matters is **records a day** (the Executive
portal shows it). Measured with made-up data:

| Records a day | Web service (steady) | Web service (peak) | MongoDB | Server RAM: minimum | comfortable |
|---|---|---|---|---|---|
| 50,000 | 2.2 to 2.3 GB | 2.4 GB | about 1 GB | **6 GB** | 8 GB |
| 150,000 | 3.1 to 3.4 GB | 3.7 GB | about 1.5 GB | 8 GB | 12 GB |
| 300,000 (estimate) | about 5.5 GB | about 6 GB | about 1.5 GB | 12 GB | 16 GB |

The estimate adds about 1.3 GB per 100,000 records a day. Server figures include Ubuntu (about 1 GB) and a large PDF
or ZIP (up to 0.4 GB). After a week, `tools/resource_check.py` compares your use with `RESOURCE_WEB_MB` and
`RESOURCE_MONGO_MB` (4096 each). To use less, lower `MGMT_PAST_RECORDS` (records the Executive portal keeps in memory,
3,000,000 by default; older days come from MongoDB) and set `ANALYST_DAY_KEEP=1` (default 3).

## Who can reach Looking Glass: `ACCESS_MODE`

| `ACCESS_MODE` | Who can open the sign-in page | Use for |
|---|---|---|
| `local` (default) | this computer only | a single analyst workstation |
| `private` | this computer + the addresses / ranges in `VIEWER_NETWORKS` | an internal deployment behind an allow list |
| `public` | any address (`VIEWER_NETWORKS=any` means the same) | an internet-facing deployment, with HTTPS in front (B5) |

Every mode needs an account with MFA behind the sign-in page, and other computers sign in over HTTPS only. For
`private` and `public`, Caddy answers on the network, Looking Glass listens on this computer only, and the firewall
must let Caddy's port through (A7, B6). For `private` the installer offers a self-signed certificate (B4b) or a
domain certificate (B4a); for `public` only a domain certificate (free, for example Let's Encrypt, or bought; B4a).
Both put Caddy in front; "No HTTPS" and your own reverse proxy are not offered, and an older installation gets Caddy
with one command (B4c). Looking Glass itself never faces the internet. Harden the server's SSH first: see the
[SSH hardening guide](https://github.com/anonghosty/ssh-hardening-guide).

---

## Where the database runs **(security)**

By default MongoDB runs on this computer, on 127.0.0.1 only. The installer can instead use an **internal** MongoDB on
another server (*Use an internal MongoDB on another server of your network*):

- **Internal only:** a private address (10.x, 172.16 to 31.x, 192.168.x, or a name resolving to one). A database on
  the internet is refused by the installer, the platform and the pipeline.
- **Encrypted:** TLS (recommended) with the CA of its certificate; certificate and server name are always checked.
  Without TLS only after you confirm the link is trusted (`MONGO_ALLOW_PLAINTEXT=1`).
- **A Looking Glass database:** after the login test it checks the structure (each report collection with its unique
  row index); a new, empty name is fine. A database holding something else is never written into: the installer offers
  to **create a new database for Looking Glass on that server**, or to **install MongoDB on this computer instead**.
- **Accounts:** with an administrator account there, it creates the platform's read-only and the pipeline's accounts;
  for someone else's MongoDB, `--print` on the account scripts (A5) shows its administrator the commands.

Settings: [CONFIGURATION.md](CONFIGURATION.md#database) (`MONGO_HOST`, `MONGO_TLS`, `MONGO_TLS_CA_FILE`,
`MONGO_TLS_CERT_KEY_FILE`, `MONGO_ALLOW_PLAINTEXT`), checked at installation, before every update, on every pipeline
run and daily.

### MongoDB on another computer: the certificate

Inside your network a self-signed certificate is fine. On the MongoDB server (replace 10.0.0.5 with `MONGO_HOST`; for
a name use `subjectAltName=DNS:mongo.example.org`; an EC key: `-newkey ec -pkeyopt ec_paramgen_curve:P-256`):

```
openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
  -keyout mongo.key -out mongo.crt \
  -subj "/CN=mongo.example.org" \
  -addext "subjectAltName=IP:10.0.0.5"
cat mongo.crt mongo.key > /etc/mongodb/tls/mongo.pem
cp mongo.crt /etc/mongodb/tls/ca.pem
chown mongodb: /etc/mongodb/tls/mongo.pem && chmod 600 /etc/mongodb/tls/mongo.pem
```

In `mongod.conf`, then restart mongod (MongoDB 8 needs `CAFile` whenever TLS is on; drop
`allowConnectionsWithoutCertificates` only to require client certificates signed by that CA):

```
net:
  port: <your port>
  bindIp: 127.0.0.1,10.0.0.5
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/tls/mongo.pem
    CAFile: /etc/mongodb/tls/ca.pem
    allowConnectionsWithoutCertificates: true
```

On the Looking Glass computer, copy only `mongo.crt` (never `mongo.key`); the guided installer asks for these `.env` values:

```
MONGO_HOST=10.0.0.5
MONGO_PORT=<your port>
MONGO_TLS=1
MONGO_TLS_CA_FILE=/etc/looking-glass/mongo-ca.pem
# only when mongod.conf requires client certificates:
MONGO_TLS_CERT_KEY_FILE=/home/<service user>/mongo-client.pem
```

A client certificate file holds a key and certificate signed by the `CAFile` CA, mode 600, owned by the service's user.
Check it (with a client certificate, add `--tlsCertificateKeyFile <file>` to `mongosh`):

```
mongosh --tls --tlsCAFile /etc/looking-glass/mongo-ca.pem --host 10.0.0.5 --port <your port>
python3 platform/deploy/mongo_tls_check.py
```

`mongo_tls_check.py` exits 0 when nothing stops, and prints each warning with its fix
([TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate)).

## A. Windows with WSL 2

### A1. WSL with systemd and mirrored networking
1. In an **administrator** PowerShell: `wsl --install -d Ubuntu-24.04`
2. systemd must be on (the default): `/etc/wsl.conf` in Ubuntu contains
   ```ini
   [boot]
   systemd=true
   ```
3. Give WSL Windows' network address, in `%UserProfile%\.wslconfig`:
   ```ini
   [wsl2]
   networkingMode=Mirrored
   ```
   Then `wsl --shutdown` in PowerShell, and open Ubuntu again.

Your Windows browser then opens `http://localhost:<your port>`. This computer's own name or address times out here
(other computers are not affected) unless you add to `.wslconfig`, then `wsl --shutdown` (every WSL distribution stops briefly):
```ini
[experimental]
hostAddressLoopback=true
```

### A2. Get the code, then the database
```bash
sudo apt update && sudo apt install -y git
cd ~ && git clone https://github.com/anonghosty/looking-glass.git looking-glass
```
Install MongoDB and the pipeline from its `database` folder ([../../database/README.md](../database/README.md)) and
load your reports once (`shadowserver run`): Looking Glass needs at least one day of reports.

### A3. Install the platform
As your own user, never root:
```bash
sudo apt install -y python3-venv python3-pip curl openssl
sudo apt install -y age   # optional
cd ~/looking-glass/platform
deploy/install.sh
```
It creates `.venv`, installs the packages, creates `.env` (mode 600) from `.env.example` and the private `data/` folder,
and writes `deploy/looking-glass.service` for your user and folder. Then fill in `.env` (`nano .env`;
[CONFIGURATION.md](CONFIGURATION.md)): at least `MONGO_USER` / `MONGO_PASSWORD` (the pipeline's account, replaced in
A5), `MAPBOX_TOKEN` and `COUNTRY` (two-letter code, for example `KE`, `NG`, `SN`, `ZA`).

### A4. The service and its timers **(security)**
The service listens on 127.0.0.1 only, sandboxed: it reads its code but writes only to `data/`, and nothing in
`data/` may run as a program. With `.env` filled in, run `deploy/install.sh` again; it asks for sudo once, for the unit
files only. That step is `deploy/service_unit.py install --all --add-missing`: it shows each unit file, then installs
and starts the web service, the unusual-activity timer, the organisational patterns timer and the update helper's path
unit (the connectors timer is opt-in: [CONNECTORS.md](CONNECTORS.md)), and names any timer not enabled and active, with
its fix. Run again, it changes only what is missing or out of date.

To leave a unit out (kept in `.env` as `LG_SKIP_UNITS`, so updates skip it too): `--skip-web`, `--skip-unusual`,
`--skip-hostpat`, `--skip-update-helper`, or `--skip-units` for all.

Check it runs on 127.0.0.1:`<your port>` only:
```bash
systemctl status looking-glass --no-pager | head -5; ss -ltn | grep <your port>; curl -s localhost:<your port>/healthz
deploy/service_unit.py health          # ok for the service and each timer
```
After changing code or `.env`: `deploy/reload.sh` (no sudo).

**Keeping WSL running** (it stops when Windows stops using it): a Task Scheduler task, trigger *At log on*, action
`wsl.exe`, arguments `-d Ubuntu-24.04 --exec sleep infinity`, "Run whether user is logged on or not" ticked.

### A5. Read-only database account **(security)**
```bash
.venv/bin/python deploy/create_readonly_db_user.py && deploy/reload.sh
```
It uses the administrator account in `.env` once, creates `lookingglass_ro` (read only, checked) and puts it in `.env`.
The old file, `.env.before-readonly`, holds the administrator password: with the pipeline beside the platform, the
script moves that account to `/etc/looking-glass/mongo-admin.env` (root only; asks for sudo) and removes the copy;
otherwise move the copy off the computer.

The pipeline's own account (database folder):
```bash
./create_pipeline_db_user.py
```
Its role (`lookingglass_pipeline_on_<database>`) may read, add, change and delete report rows and create collections
and indexes, but not drop or rename them, nor touch another database; the rights are checked before `.env` changes.
The administrator account stays in `/etc/looking-glass/mongo-admin.env` (`sudo cat` it), out of the programs' reach.
The installer does all this; an existing installation: [the pipeline's own account](#the-pipelines-own-database-account).
For someone else's MongoDB, `--print` on either script shows their administrator the commands; they give you the
password, and their own account is never needed.

### A6. The first administrator **(security)**
On the computer itself (your Windows browser counts), open `http://localhost:<your port>`:
1. **Let's get started** asks for the one-time **setup code**: `cat data/setup_code` in the platform folder. It proves
   you reach the server itself, works once, and is deleted when the administrator exists.
2. Enter your full name, organisation, email, country, a user name and a strong password.
3. Scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS...) and type the code it shows.
4. Keep the 8 recovery codes offline. Never paste them, or the key, into chat or email.

Colleagues use **Create an account** on the sign-in page; approve them in **Admin → Users** with a role (external,
analyst or admin; [USER_GUIDE.md](USER_GUIDE.md)). If every administrator is locked out: `manage/manage_users.py add YOURNAME --admin`.

### A7. Windows firewall **(security)**
Two layers decide whether other computers reach `<your port>`: the Windows Defender Firewall and the Hyper-V firewall
for WSL. Used only on this computer, no rule may open `<your port>`. List them (administrator PowerShell):
```powershell
Get-NetFirewallRule -Enabled True -Direction Inbound | Where-Object { ($_ | Get-NetFirewallPortFilter).LocalPort -contains '<your port>' } | Select DisplayName, Profile
```
```powershell
Get-NetFirewallHyperVRule | Where-Object { $_.LocalPorts -contains '<your port>' } | Select Name, DisplayName, RemoteAddresses
```
Disable any with `Disable-NetFirewallRule -DisplayName "<name>"` and
`Get-NetFirewallHyperVRule | Where-Object DisplayName -eq "<name>" | Remove-NetFirewallHyperVRule`.
Keep untrusted networks (hotel, mobile hotspot) on the **Public** profile. The Hyper-V firewall blocks every port by
default, so other screens (A8) need a Hyper-V rule and a Windows Defender rule. On Ubuntu itself, only `ufw` (or your
own firewall) decides.

### A8. Other screens (optional)
For a TV, wall screen or colleagues' computers:
1. **HTTPS:** `deploy/make_tls_cert.sh` makes a certificate for this computer's names and addresses, switches the
   service to HTTPS and prints its SHA-256 fingerprint. On each screen, trust it only if the fingerprint on the warning
   page matches the one you got from the person who ran the script, in person or by phone (never by e-mail or chat):
   - **Windows:** copy `data/tls/cert.pem` as `looking-glass.crt`, double-click, Install Certificate, Local Machine,
     "Trusted Root Certification Authorities".
   - **macOS:** double-click to add it to the System keychain, open it, set Trust to "Always Trust".
   - **Ubuntu:** `sudo cp cert.pem /usr/local/share/ca-certificates/looking-glass.crt` then `sudo update-ca-certificates`.
     Firefox keeps its own list: Settings, Certificates, View Certificates, Authorities, Import.

   Your organisation's CA certificate can replace the two files in `data/tls/`. **Never click past a certificate
   warning for Looking Glass**: on a screen that trusts the certificate it means something is wrong; tell the
   administrator. The certificate is named after the first name you give (`deploy/make_tls_cert.sh lookingglass.example.org`),
   else this computer's name, never the product's, so scanners cannot list installations by it. Run the script
   again to replace a certificate an older version named "Looking Glass" (old pair kept in `data/tls/previous-<time>/`).
2. **Listen on the network:** `deploy/install.sh --network`, the A4 commands, `sudo systemctl restart looking-glass`.
3. **`.env`:** `ACCESS_MODE=private` with `VIEWER_NETWORKS=<screen address or range>` (for example `192.168.10.0/24`),
   or `ACCESS_MODE=public`; other host names in `ALLOWED_HOSTS`. Then `deploy/reload.sh`.
4. **Firewall:** open `<your port>` to those screens only, **Private** profile, both layers (administrator PowerShell):
   ```powershell
   New-NetFirewallRule -DisplayName "Looking Glass (screens)" -Direction Inbound -Protocol TCP -LocalPort <your port> -RemoteAddress <screen-address> -Profile Private -Action Allow
   ```
   ```powershell
   New-NetFirewallHyperVRule -Name LookingGlassScreens -DisplayName "Looking Glass (screens)" -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts <your port> -RemoteAddresses <screen-address> -Action Allow
   ```
5. **On the screen:** open `https://<computer-name>:<your port>` and sign in. A public screen uses an **external**
   account (always masked) or `PUBLIC_DEMO=1`, with **Stay signed in** (5 days).

---

## B. Linux server (Ubuntu)

Requirements: [What you need](#what-you-need).

### B1. System and database
```bash
sudo apt update && sudo apt install -y python3-venv python3-pip git curl openssl ufw
sudo apt install -y age   # optional
sudo adduser --system --group --home /opt/looking-glass lookingglass     # a dedicated service account
sudo -u lookingglass -H git clone https://github.com/anonghosty/looking-glass.git /opt/looking-glass/src   # the code
```
Install MongoDB and the pipeline from `/opt/looking-glass/src/database` ([../../database/README.md](../database/README.md)),
with `net.bindIp: 127.0.0.1` and `security.authorization: enabled` in `/etc/mongod.conf`. A MongoDB on another server
accepts only this server, over TLS. With the pipeline under another account than `lookingglass`, every account on the
server can read report file names, sender domains and mail subjects in `database/shared/`.

### B2. Platform
```bash
sudo -u lookingglass -H bash -c 'cd /opt/looking-glass/src/platform && deploy/install.sh'   # the code is from B1
sudoedit /opt/looking-glass/src/platform/.env          # MongoDB, MAPBOX_TOKEN, COUNTRY (CONFIGURATION.md)
```

### B3. Service **(security)**
`deploy/looking-glass.service` runs as `lookingglass`, sandboxed as in A4, on 127.0.0.1 only: only the reverse proxy
(B5) talks to it. `lookingglass` has no sudo, so with `.env` filled in, install the units from your own account
(`LG_SKIP_UNITS` in `.env` leaves units out):
```bash
cd /opt/looking-glass/src/platform
sudo .venv/bin/python deploy/service_unit.py install --all --add-missing --as-user lookingglass --name looking-glass --yes
sudo -u lookingglass .venv/bin/python deploy/service_unit.py health
systemd-analyze security looking-glass --no-pager | tail -1
```

### B4. Accounts and database **(security)**
```bash
sudo -u lookingglass .venv/bin/python deploy/create_readonly_db_user.py && sudo systemctl restart looking-glass
```
First administrator: read the code (`sudo -u lookingglass cat data/setup_code` in the platform folder), open
`http://localhost:<your port>` on the server, over an SSH tunnel (`ssh -L <your port>:127.0.0.1:<your port> you@server`,
then `http://localhost:<your port>` on your computer) or at the proxy's HTTPS address, choose **Let's get started** and
type the code. Or: `sudo -u lookingglass manage/manage_users.py add YOURNAME --admin`.

### B4a. HTTPS with a certificate bought for a domain **(security)**
Recommended for an internet-facing site (installer: "A certificate bought for a domain name"). You need the domain (for
example `lookingglass.example.org`), its certificate, the private key (no passphrase) and usually the intermediate
certificates. Nothing is installed if a check fails:

| Check | Refused when |
|---|---|
| key | it is not the certificate's own key, is protected by a passphrase, or is weaker than RSA 2048 / EC 256 bits |
| domain | the certificate does not name the domain (a wildcard `*.example.org` covers one label) |
| dates | it has expired or is not valid yet (fewer than 30 days left is said, not refused) |
| chain | it does not verify against the trusted roots, even with the intermediate certificates given |
| DNS | (a note only) the domain does not point to an address of this computer; nothing is asked of an outside service |

The files go to `platform/data/tls/` (key readable only by Looking Glass's user), and **Caddy** answers on port 443;
Looking Glass listens only on `127.0.0.1` (a port from 5000 to 5099), so slow connections cannot hold it up.

- `deploy/caddy_front.sh` installs Caddy from its signed repository (key fingerprint
  `65760C51EDEA2017CEA2CA15155B6D79CA56EA34` only), copies the certificate root-owned to `/etc/caddy/looking-glass/`
  and writes `/etc/caddy/Caddyfile`. A Caddyfile you wrote is never replaced: the installer stops and says so.
- Caddy fetches no certificate, has no admin endpoint, reads headers within 10 seconds, speaks HTTP/1.1 and HTTP/2
  over TCP only, names itself nowhere, and reaches Looking Glass over HTTPS, checking its certificate for the domain.
  Its service is locked down (drop-in `caddy.service.d/looking-glass.conf`, 1 GB of memory, 512 processes, no OCSP
  stapling, security updates automatic); an nftables table (`inet lg_caddy`) lets it send only to this computer, 100
  connections per address (`deploy/caddy_front.sh setup --conn-limit N`).
- The installer opens 443 in an active `ufw` (`private`: only from the networks in `VIEWER_NETWORKS`; when you change
  them, change the rules too), checks `https://lookingglass.example.org` through Caddy and records it in
  the audit log. Point the domain's DNS record at the server's public address.

**Renewal:** the bell warns 30, 14 and 3 days before expiry. As Looking Glass's user (same checks; previous pair kept
in `data/tls/previous-<time>/`; reload, site checked; copied to Caddy with one sudo):
```bash
manage/install_cert.sh lookingglass.example.org new.crt new.key ca-bundle.crt
manage/install_cert.sh --check lookingglass.example.org new.crt new.key ca-bundle.crt   # the checks only
manage/install_cert.sh --status                                                       # domain, days left
```

### B4b. HTTPS on an internal network: a self-signed certificate, with Caddy in front **(security)**
The installer's first choice for `private`: `deploy/make_tls_cert.sh` makes a certificate for this computer's names and
addresses, and `deploy/caddy_front.sh setup --internal` puts Caddy in front as in B4a, on the port people use, for any
name or address. Caddy checks Looking Glass (`127.0.0.1`) under the first certificate name that is not `localhost`.
Trust the certificate on each screen after checking its fingerprint (A8). It is trusted only for what it lists, so:
- **A fixed address** (DHCP reservation or static, from IT), for example `https://10.20.0.15:8999`; or better,
- **a name in your organisation's DNS** (for example `lookingglass.example.internal`), then
  `deploy/make_tls_cert.sh lookingglass.example.internal` (it runs `sudo deploy/caddy_front.sh sync`). The server's
  `/etc/hosts` does not help; without DNS use each screen's hosts file (`C:\Windows\System32\drivers\etc\hosts` on
  Windows). Passkeys also need a name and a trusted certificate (Security → Sign-in check).
- **A laptop that moves networks** gets a warning at unlisted addresses: use its name, or make the certificate again.

A new address or name: run `deploy/make_tls_cert.sh` again (sudo may ask). If it says `NOT FINISHED` (exit code 3), run
`sudo deploy/caddy_front.sh sync` at once: until then visitors get an error (502). Your own certificate authority:
put its certificate in `data/tls/` and add `--ca-bundle` to setup.

### B4c. Caddy in front of a running installation **(security)**
An installation from before Caddy answers the network itself; the bell says so daily, as does Settings → Task monitor
(**In front of Looking Glass**). In the platform folder:
```bash
sudo deploy/caddy_front.sh adopt
```
It reads `.env`, address, port and `data/tls/`, says what will change and asks once:
- **Same port:** Caddy takes it; Looking Glass moves to `127.0.0.1` on a port from 5000 to 5099.
- **Same certificate:** an internal installation keeps its own (or gets one); a public one needs its domain's
  certificate first (`manage/install_cert.sh`, B4a); a self-signed one is refused.
- **`.env`:** `TRUST_PROXY=1` and the new `LG_PORT`. Accounts, settings and data do not change.
- **Copies first:** the service file and `.env` go to `backups/caddy-adopt-<time>/`; a failed step puts everything back.
- **Refused, nothing changed:** a Caddyfile someone else wrote, and a `local` installation.

The change or a failed attempt is in the audit log. To undo: copy the two backup files back, run
`sudo deploy/caddy_front.sh remove`, then `sudo systemctl daemon-reload && sudo systemctl restart looking-glass`.

`./install.sh` run again: *Only this computer* stops before any change while Caddy is in front (run `remove` first). With
`platform/.env` kept, that file decides: `local` gets no Caddy; otherwise `TRUST_PROXY=1` is set in it. Replaced,
`REF_SECRET`, `CONNECTOR_KEY_SECRET`, `BACKUP_DIR` and `BACKUP_PUBLIC_KEY` stay (pipeline: `DATA_DIR`); the summary names
every other setting that goes back to the example's value. With the self-signed answer, a certificate in `data/tls/` that still
fits stays when it is self-signed or was copied in by hand; a new one covers an earlier self-signed one's names too. One
installed with the domain answer or `manage/install_cert.sh`, your own authority's too, is replaced: the summary says so, a
copy stays in `data/tls/previous-<time>/`.

### B5. HTTPS with a reverse proxy **(security)**
**Caddy** gets and renews certificates by itself for a name reachable from the internet (internally: your CA or `tls
internal`). `/etc/caddy/Caddyfile`:
```
lookingglass.example.org {
    reverse_proxy 127.0.0.1:<your port>
    encode gzip
}
```
Or **nginx**:
```nginx
server {
    listen 443 ssl http2;
    server_name lookingglass.example.org;
    ssl_certificate     /etc/ssl/lookingglass/fullchain.pem;
    ssl_certificate_key /etc/ssl/lookingglass/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / {
        proxy_pass http://127.0.0.1:<your port>;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        client_max_body_size 64k;
    }
}
server { listen 80; server_name lookingglass.example.org; return 301 https://$host$request_uri; }
```
In `.env`, then `sudo systemctl restart looking-glass`:
- `TRUST_PROXY=1`: client address and `https` come from the headers of a proxy on this computer (session binding,
  address checks, Secure cookies). The proxy **must** send `X-Forwarded-For` (Caddy does; nginx with the lines above),
  else every page is a plain "Bad Request."
  ([Troubleshooting](TROUBLESHOOTING.md#every-page-says-only-bad-request-and-the-journal-says-a-request-did-not-carry-x-forwarded-for));
  an SSH tunnel to `<your port>` is refused too. The **last** `X-Forwarded-For` address and `X-Forwarded-Proto` count,
  so an appending proxy (`$proxy_add_x_forwarded_for`) cannot be fooled into `127.0.0.1`. Behind a CDN or load
  balancer, have nginx's `real_ip` module replace the header, or sign-in limits and session binding see that proxy;
- `ALLOWED_HOSTS=lookingglass.example.org`;
- `ACCESS_MODE=private` with `VIEWER_NETWORKS=` your CSIRT's address ranges, or `ACCESS_MODE=public`.

Looking Glass sends **Strict-Transport-Security** itself over HTTPS: one year (`HSTS_MAX_AGE`, seconds);
`HSTS_INCLUDE_SUBDOMAINS=1` and `HSTS_PRELOAD=1` only if every name under the domain is on HTTPS for good.
`HEAVY_PER_USER` and `HEAVY_PER_MINUTE` limit heavy views ([CONFIGURATION.md](CONFIGURATION.md)); at the proxy: nginx
`limit_req_zone $binary_remote_addr zone=lg:10m rate=20r/s;` in `http {}` and `limit_req zone=lg burst=60 nodelay;` in
the `location`, or Caddy's `rate_limit` plug-in.

### B6. Firewall
```bash
sudo ufw default deny incoming && sudo ufw allow OpenSSH
sudo ufw allow from 10.20.0.0/24 to any port 443 proto tcp     # your CSIRT network only (or: sudo ufw allow 443/tcp)
sudo ufw enable
```
`<your port>` and MongoDB's port stay closed to the network.

---

## After installing (both setups)

With **Check the installation at the end**, the installer already ran steps 1 and 2 (plus `tests/check_libraries.py`,
`deploy/verify_install.py --links-only`, the check before every service start, and in a git checkout the release
signature, `deploy/verify_install.py --fetch`, else NOT RUN; NOT CHECKED when there is no release tag or GitHub cannot be
reached). It never runs the test suite.

1. Security protections (about 10 minutes, must end with **ALL PASSED**): creates and removes its own test accounts,
   signs in and out, writes audit entries, changes none of your data; refuses to run without `LG_LIVE_RETEST=1`:
   ```bash
   LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
   ```
2. Pipeline setup, platform environment and installed code (read only):
   ```bash
   ../database/check.sh
   tools/envcheck.sh
   deploy/verify_install.py
   ```
   The full suite (`tests/run_all_checks.sh`) runs only on a test system with made-up data, never on a live server
   ([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).
3. Sign in; in **Settings** choose your country and constituency ([USER_GUIDE.md](USER_GUIDE.md)).
4. Network names instead of AS numbers: `.venv/bin/python manage/asn_registry.py 7`
5. Restrict the Mapbox token to your site's address.
6. Make a backup key on your own computer, put its public half in `backup_public_key`, back up (`manage/backup.sh`
   encrypts to it) and copy the archive off the computer ([OPERATIONS.md, Backups](OPERATIONS.md#backups)).
7. Encrypt the server's disk (LUKS; BitLocker for WSL): MongoDB does not
   ([OPERATIONS.md, Encryption at rest](OPERATIONS.md#encryption-at-rest)); **Settings → Task monitor** shows it.
   Day-to-day running: [OPERATIONS.md](OPERATIONS.md).

## Malware name lists (MISP Galaxy and MITRE ATT&CK)

The installer asks **Download the public lists that explain malware names now?** (Yes by default). MISP Galaxy
(Malpedia, Botnet and Tool clusters) and MITRE ATT&CK (malware and tools) explain names neither the researchers nor
Malpedia do ("Also described by" on every card); ATT&CK and MITRE CTID's KEV mappings give the techniques on reports,
advisories and CVE cards (of known exploited CVEs). Fetched: public files from `raw.githubusercontent.com` and one
listing from `api.github.com` (the largest about 55 MB), nothing about your reports sent; kept: small indexes
(`data/names_misp_galaxy.json`, `data/names_attack.json`, `data/attack_kev.json`). Without them such a name shows "No
definition yet" and no techniques show.

In the `platform` folder:
```bash
manage/fetch_offline_names.py --force --schedule   # skipped at installation: download, refresh weekly (Mondays 04:17)
manage/fetch_offline_names.py --force              # refresh now
manage/fetch_offline_names.py --status             # what is installed, when, which versions
```
Or **Refresh sources** on the Research page (administrators). More:
[OPERATIONS.md, Offline name sources](OPERATIONS.md#offline-name-sources-datanames_misp_galaxyjson-datanames_attackjson).

## The libraries: only files that match the lock

Lock files (`platform/requirements.lock`, `database/requirements.lock`, `docs/requirements.lock`) name every library
at one version with the sha256 of every file; they are made from `requirements.txt` on purpose, never during an
installation ([OPERATIONS.md, Updating the libraries on purpose](OPERATIONS.md#updating-the-libraries-on-purpose)).
Everything installs through `platform/deploy/safe_libraries.py` (the pipeline has a copy beside `deploy.sh`). Sources,
in order, **every file checked against this folder's lock**:

1. **PyPI.**
2. **The library repository** [github.com/anonghosty/looking-glass-libraries](https://github.com/anonghosty/looking-glass-libraries),
   `looking-glass-libraries-<release>.tar.gz` (Python 3.12, 3.13, 3.14; x86_64, aarch64). The release is the newest
   tag (`git describe --tags`), else the first heading of `CHANGELOG.md` (`## 2026-11-28 (2)` is `v2026.11.28.2`;
   `## Unreleased` skips this source).
3. **The local copy** `~/looking-glass/libraries/<release>/platform/` and `.../database/` with `SHA256SUMS`, read-only,
   for the last 2 releases, not in backups. Without internet, unpack the release's
   `looking-glass-libraries-<release>.tar.gz` there and run the installer.

Only wheels, never source packages. The new environment is built **beside** the running one (`.venvs/`); `.venv`
switches only when every file matched, installed and loads.

### On a slow connection

One live line per download; a note once below about 50 KB/s for 30 seconds. No data for 60 seconds: retried three
times (`retrying (1 of 3)`), then the next source. If none has the file: `The download failed for: <library> (<reason>)`,
nothing changed; run it again on a steadier connection.

### When a library file does not match

A file whose sha256 is not in the lock, or a library in no lock, is **refused** (possibly tampered with). A warning
names library, version, source and both sha256 values, and the next source is tried. If none matches: **"Nothing was
changed"**. It is recorded in `suspected-packages.json` and `suspected-packages.txt` (top of the Looking Glass folder for
the guided installer, else `platform/` or `database/`), the installer's log, and after a restart the **audit log**
(System tab: "Library file refused") and the **administrators' bell**.

### Reporting suspected library files

Report `suspected-packages.txt` (names, versions, sources and hashes only) privately: **Security → Report a
vulnerability** in the [Looking Glass repository](https://github.com/anonghosty/looking-glass/security), or as
`.github/SECURITY.md` describes. Keep it until it has been looked at.

## Updating

Problems after an update: [TROUBLESHOOTING.md, Install and update](TROUBLESHOOTING.md#install-and-update).

### Before updating

**`IMAP_VERIFY_TLS` is gone:** with `false`, `no`, `off` or `0` in the pipeline's `.env`, no e-mail is read until the
line is removed. A mail server's own certificate goes in `IMAP_TLS_CA_FILE` first ([MAIL_SETUP.md](MAIL_SETUP.md), D).

**`database/shared/`** is closed to other accounts at the pipeline's next run. With two accounts (B1), also after a later
split, others on that server can read its report file names, sender domains and mail subjects. A second platform under
another account that reads this pipeline, while a platform of the pipeline's own account stands beside it, loses its view,
and there is no switch: it must run under the pipeline's account.

From v2026.12.18.2 or earlier, look for these lines in the two `.env` files; they count differently now:

- **`MAIL_AUTH`:** `enforce   # ...`, `off   # ...` or an unknown word was `log`, now `enforce`; `log   # ...` stays `log`.
- **`REGISTRATION=false`, `no`, `off`** or an unknown word: was open, now closed.
- **`PUBLIC_DEMO=true`, `yes`, `on`** or an unknown word: was off, now masks everything for everyone.
- **`TRUST_PROXY=true`, `yes`, `on`** or an unknown word: was off, now on. Without a reverse proxy write `0`, or pages
  opened on the server itself answer 400.
- **`private` with `ufw`:** let the port in only from your networks ([B6](#b6-firewall)); earlier installers opened it.

Afterwards: findings keep their "Act by" date; figures and files made before stay as they are and are not comparable one
to one; a code naming an IPv6 sinkhole report can find more devices, those of its IPv4 report too.

### Updating from Settings

**Settings → Update** (administrators): backup, the release checked against the maintainer's signature, libraries,
restart and health check ([USER_GUIDE.md](USER_GUIDE.md#update)). It needs the update helper,
installed once in the platform folder as the installation's user:

```bash
deploy/update_helper.sh install       # asks for sudo; installs <service>-update.path and <service>-update.service
deploy/update_helper.sh status        # whether it is installed, and the last run
```

The helper runs as that user, never root, and changes only the Looking Glass folder. Without the backup key
the update stops before changing anything ("NOT BACKED UP: no public key":
[making the backup key](OPERATIONS.md#making-the-backup-key-step-by-step)).

### Updating by hand

In the platform folder as the installation's user (never root):

```bash
deploy/update.sh                     # to the newest release; or: deploy/update.sh vYYYY.MM.DD
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py && tools/envcheck.sh   # never the full test suite on a live server
```

- On a git checkout, `deploy/update.sh` is the Settings → Update run (`deploy/update_run.py --update`): only a newer
  GitHub release whose tag the maintainer's key signed; backup, code, libraries, reload, health check, rollback on
  failure. It never runs `git pull`. Then, in one sudo, `deploy/service_unit.py install --all` replaces out-of-date
  units and adds missing ones, except those in `LG_SKIP_UNITS` (`.env`); `--skip-*` switches work for one run.
- A folder from a release file (no git, for example the "Source code" archive) becomes a git checkout on its first
  Settings → Update (`deploy/update.sh` refuses it), only if every file the signed release tracks is exactly as
  released; a changed file stops it, named. A file the release adds that already exists is named, never overwritten.
  Older releases: *One-time steps* below.

**The unit files.** An update cannot write units (that needs sudo), so it names each out of date or MISSING, as do the
bell and **Security → Service files**. Then:

```bash
deploy/update.sh --units-only                    # shows every change, asks once, one sudo for every unit, then health
```

Or `deploy/service_unit.py install --all --dry-run` (writes nothing), `install --all` (asks once; old files in
`backups/service-<time>/`), `health` (ERROR names what to do), `check --all` (compares only). A new unit (for example
`hostpat_worker.py`, hourly) is written, enabled, started and checked. Connectors stay opt-in
([CONNECTORS.md](CONNECTORS.md)). "Skipped due to exec condition":
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#skipped-due-to-exec-condition).

`deploy/update_libraries.sh` checks the computer, builds environments beside the running ones from the locks, runs
`tests/check_libraries.py` and leaves unchanged ones alone; if it stops, nothing changed
([When a library file does not match](#when-a-library-file-does-not-match)).

**A `git pull` on its own is not an update:** until `deploy/update_libraries.sh` and `deploy/reload.sh` have run, the
service may not start (`activating (auto-restart)`, exit status 3).

**Old files are moved aside.** A code file the previous release shipped and this one does not goes to
`backups/stale-<date>-<time>/` under the same path, named, and listed in `moved.log`.
Nothing is deleted: move a file back to restore it. Files Looking Glass never shipped stay and are named.
Your data, `.env`, Python environments, logs, backups, certificates and report folders are never touched.
`LG_KEEP_STALE=1` only lists. A missing or doubtful release list, or a first update from a release without a history
list, moves nothing.

### One-time steps when updating from an older release

**From v2026.12.11 or earlier**, once, as the installation's user (Settings → Update cannot): on git,
`deploy/update.sh`; from a release file, unpack it over the folder, then `deploy/update_libraries.sh` (it also sets
`data/` back to 700), `deploy/reload.sh` and `deploy/service_unit.py install --all`.

`deploy/update.sh` installs the update helper and the timers itself. Older than 2026-11-25: open to the internet, tell
users first that their next sign-in registers two passkeys and needs the host name, not the IP address; with
connectors, `deploy/connectors_timer.sh install`; `private` (Caddy in front), or older than 2026-11-23 with a bought
certificate: run `./install.sh` again with the same answers.

An update names what else it needs, once each:

- **Service files:** `deploy/service_unit.py install --all --dry-run`, `install --all`, `health` (platform folder,
  installation's user); your `sudo systemctl edit` additions stay. `python3 deploy/service_unit.py check` needs no sudo.
- **First administrator:** choose once who no other administrator can remove: `manage/manage_users.py first NAME`, as
  Looking Glass's own user ([OPERATIONS.md](OPERATIONS.md#the-first-administrator)).
- **Start of work:** off until set in Settings → Country ([USER_GUIDE.md](USER_GUIDE.md#7-settings-administrators)).
- **Caddy:** `sudo deploy/caddy_front.sh update` once (`http://` then opens `https://`; rolled back on failure). For the
  option name `tls_trust_pool`: `sudo deploy/caddy_front.sh sync` (internal) or `setup`, or only that line:
  ```bash
  sudo cp -p /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-trust-pool
  sudo sed -i 's/tls_trusted_ca_certs /tls_trust_pool file /' /etc/caddy/Caddyfile
  sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo systemctl restart caddy
  ```
  Without Caddy an older installation keeps working (daily bell): rerun the installer or B4c; a public one on a
  self-signed certificate or its own proxy needs a domain certificate first.
- **Firewall (ufw):** no update changes the rules. A `private` one set up with v2026.12.18.2 or earlier may still
  let Caddy's port in from anywhere (Looking Glass refuses other networks). Run `./install.sh` again, or, with your port,
  the first line for each network in `VIEWER_NETWORKS` (`internal` is four: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
  fc00::/7; `ufw` may refuse the last with IPv6 off: skip it). Only when
  `sudo ufw status` lists them, the second line once:
  ```bash
  sudo ufw allow from 10.20.0.0/24 to any port 443 proto tcp comment "Looking Glass HTTPS"
  sudo ufw delete allow 443/tcp
  ```
- **Pipeline check:** `./check.sh` in the database folder ([OPERATIONS.md](OPERATIONS.md#checking-your-installation)).
- **Connector keys:** enter each stored key again with **New key** (Settings → Connectors); a key in `.env` as `LG_TARGET_<ID>_KEY` needs nothing.
- **Bell "definitions set aside":** rename or remove the definition ([TROUBLESHOOTING.md](TROUBLESHOOTING.md#the-bell-says-n-definitions-set-aside)).
- **`PLATFORM_DIR=<the platform folder>`** in the pipeline's `.env` when the platform is not at `../platform` ([CONFIGURATION.md](CONFIGURATION.md#the-database-pipeline-from-the-platform)).
- **Quarterly purge** (off until turned on in Settings → Quarterly): each quarter, in the database folder,
  `./confirm_purge.sh` shows the quarter due and `./confirm_purge.sh <quarter>` (for example `./confirm_purge.sh 2026Q4`)
  confirms it once its report is VALID ([OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge)).
- **Pipeline database account:** [check which one it uses](#the-pipelines-own-database-account).
- **Backup key:** without one the update stops ([Updating from Settings](#updating-from-settings)).
- **MongoDB log rotation,** if Looking Glass installed MongoDB (Looking Glass folder): `sudo database/mongo_log_rotation.sh --now`
  (daily or past 100 MB, 14 compressed logs; safe to repeat; no restart).
- **Sectors** come from network types (Settings → **Network names & types**; Shadowserver's is *Industry
  (Shadowserver)*); unset types show Unknown: use **Identify networks**, and **Edit on the Definitions page**.
  **Make it again** (Settings → Quarterly) recounts a past quarterly report.
- **Report runs** that refused, failed or quarantined a report show on the bell and Settings → Task monitor
  (**What went wrong**, **To check**; [OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)).
- **Quarantine:** mail neither validly signed by nor sent From Shadowserver is always quarantined, kept
  `QUARANTINE_KEEP_DAYS` days (10; Settings → Workers → *Days the quarantine keeps files*) and then purged: release
  what you want before updating. Domain (TLD) reports are in Settings → Workers → **Reports not loaded**: do not rename them.
- **Accounts and network:** **Admin → Users → Add a person** makes one-time sign-up links; `VIEWER_NETWORKS` accepts
  `internal`; if the bell says the address no longer matches the self-signed certificate or `MONGO_BIND`, run
  `cd platform && deploy/make_tls_cert.sh <the name or address people use>`.
- **`/healthz` answers this computer only:** `curl -sk https://localhost:<your port>/healthz`, or through the proxy. A
  certificate named "Looking Glass" keeps that name until `deploy/make_tls_cert.sh <the name people use>` (screens
  trust it again).
- **Libraries:** `deploy/update_libraries.sh` once (platform folder), then `deploy/reload.sh`.
- **Every update first checks** the MongoDB certificate rules (one that stops, stops the update before any change:
  [TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate))
  and the top of both folders (move aside an entry it names, with the command given).
- **Report feed:** `ssh -V` must show OpenSSH 8.1 or later. Report-text numbers: [SECURITY.md](SECURITY.md#numbers-in-report-text).
- **Guided installer:** a value `.env` cannot hold as typed stops it at the start; change that password where it is
  set before rerunning.
- **Maintainers only:** `.maintainer_paths` (a plain file, not writable by group or others; one path and reason per line).
- **`deploy/looking-glass.service.template` changed:** `python3 deploy/service_unit.py install` in `platform` (asks first).

### The pipeline's own database account

**Fresh installation, MongoDB on this computer:** no step, the installer makes the account (by hand:
[A5](#a5-read-only-database-account-security)). On someone else's MongoDB: the last case below.

**Existing installation:** an update does not make it, so reports may still load as the MongoDB administrator. In the
Looking Glass folder:

```bash
cd database && grep '^MONGO_USER=' .env
```

**`lookingglass_pipeline`, MongoDB on this computer:** set its rights again (safe to repeat; the password stays):

```bash
sudo cat /etc/looking-glass/mongo-admin.env | ./create_pipeline_db_user.py --update-rights
```

No such file: `./store_mongo_admin.sh` first, which moves the account there from
`env_backups/.env.before-pipeline-account`. That missing too: an administrator of this MongoDB runs what
`./create_pipeline_db_user.py --print` shows.

**Another name, MongoDB on this computer:** between two report runs, back up, then make the account (asks for sudo to
move the administrator's account to `/etc/looking-glass/mongo-admin.env`):

```bash
../platform/manage/backup.sh && ./create_pipeline_db_user.py
```

**Someone else's MongoDB, either name:** `./create_pipeline_db_user.py --print` shows the commands for their
administrator and the lines for this `.env`.

Then, in the same folder, `./check.sh`.

## Checking a release's signature

Every release tag and every commit on `main` is signed with the maintainer's SSH key (on GitHub: **Looking Glass
commit signing**):

```
SHA256:OgsRca17219/hsf7eF8MztBJXbPMgEYzatsAqKWznlU (ED25519)
```

To check a release tag (here `v2026.11.29`) in your copy of the repository:

```bash
curl -s https://api.github.com/users/anonghosty/ssh_signing_keys \
  | python3 -c 'import json,sys; [print("* namespaces=\"git\"", k["key"]) for k in json.load(sys.stdin)]' > allowed_signers
ssh-keygen -lf <(cut -d' ' -f3- allowed_signers)        # must show the fingerprint above
git -c gpg.ssh.allowedSignersFile=allowed_signers tag -v v2026.11.29
```

A good tag ends with `Good "git" signature ... with ED25519 key SHA256:OgsRca...`, the fingerprint above. On GitHub,
signed commits and tags show **Verified**.

**Installed files:** `python3 deploy/verify_install.py --fetch` in the `platform` folder (`--folder ../database` for
the pipeline) fetches the signed tag, checks it against the key above and names every installed code file changed,
added or missing. It is the tool's only connection. Without `--fetch` it compares with the local list, which someone
able to change the code could change too.

## Uninstalling

`./uninstall.sh` at the top of the Looking Glass folder, as the user who installed it, shows what it removes and keeps
and asks first.

| Command | Removes | Keeps |
|---|---|---|
| `./uninstall.sh` | platform service, helper services, timers, update path unit, pipeline schedule, the installer's firewall rule for Caddy ("Looking Glass HTTPS"), the `shadowserver` command | reports database, MongoDB, this folder |
| `./uninstall.sh --remove-database` | also the reports database, accounts `lookingglass_pipeline`, `lookingglass_ro` and `lookingglass_backup`, role `lookingglass_pipeline_on_<database>`; `/etc/looking-glass` (the MongoDB administrator account) unless a MongoDB Looking Glass set up or took over stays | other databases, accounts, roles |
| `./uninstall.sh --remove-mongodb` | also MongoDB and **all** its data, only if Looking Glass installed it | a MongoDB that was there before Looking Glass (never touched) |
| `./uninstall.sh --remove-files` | also this folder | `/etc/looking-glass-audit` (the audit signing key: older audit logs and backups are checked with it) |
| `./uninstall.sh --all` | everything above | system packages, that key |

- `--dry-run` (with any option) changes nothing.
- With `whiptail`, windows: **Go ahead** or **Cancel** (default), then the word for each kind of data (**Keep it**
  keeps it); else text questions.
- The database is reached by the pipeline's own rules (an internal address, TLS); where they refuse, no data is deleted.
- Deleting data needs the typed database name, `remove-mongodb` or folder name, never a button; a wrong word keeps the
  data and stops. Unattended: `--yes --i-understand-data-loss`.
- Only what belongs to **this** folder goes; other installations, cron jobs and a MongoDB it did not install stay.
- **Back up first:** `platform/manage/backup.sh` (needs `platform/backup_public_key`:
  [OPERATIONS.md, Backups](OPERATIONS.md#backups)) and `mongodump`.
- Your own firewall rules for the platform's port (A7 / B6) stay.
- Caddy and its rule go only when the port after `reverse_proxy https://127.0.0.1:` in `/etc/caddy/Caddyfile` is
  `LG_PORT` in `platform/.env`; else `sudo platform/deploy/caddy_front.sh remove`.
- **Exit 1:** Caddy in front could not be removed; it says why and keeps the folder that can remove it.
- `~/looking-glass/libraries` goes with `--remove-files` only inside this folder; elsewhere:
  `chmod -R u+w ~/looking-glass/libraries && rm -r ~/looking-glass/libraries`.
- After a plain `./uninstall.sh`, `./install.sh` reinstalls with the kept settings and data.

## Troubleshooting

Every known problem and its fix: [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
