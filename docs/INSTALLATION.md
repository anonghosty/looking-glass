# Installing Looking Glass

## The easy way: the guided installer

![The guided installer](media/screens/95-guided-installer.png)

On Windows, do [A1](#a1-wsl-with-systemd-and-mirrored-networking) first (systemd and mirrored networking), then
run these steps in the Ubuntu window. On Ubuntu, run them in a terminal, as the ordinary user who will run Looking Glass
(not as root).

1. **Bring Ubuntu up to date first**, so the installer does not have to wait for Ubuntu's own updates:
   ```bash
   sudo apt update && sudo apt upgrade -y
   [ -f /var/run/reboot-required ] && echo "Restart the computer now, then continue" || echo "Up to date"
   ```
   If it says to restart, do so first (on Windows with WSL: `wsl --shutdown` in PowerShell, then open Ubuntu again).
2. **Install git**, if the computer does not have it yet:
   ```bash
   sudo apt install -y git
   ```
3. **Get the code:** clone the repository and go into it.
   ```bash
   git clone https://github.com/anonghosty/looking-glass.git
   cd looking-glass
   ```
4. **Run the installer:**
   ```bash
   ./install.sh
   ```
   It asks its questions in windows (`./install.sh --text` for plain prompts), checks every answer (mailbox login,
   tokens, MongoDB, ports), installs both parts and runs the checks.
   - **Back** on every question returns to the one before, keeping your earlier answers (in text mode, type `<`).
     **Esc** stops the installation. Passwords are never written down, so a password question comes back empty.
   - **Who may open it:** *this computer only*, *this computer and chosen networks* (then: *any computer on our
     internal network*, every private address and never the internet, or only the addresses and ranges you list), or
     *anyone* (internet-facing, HTTPS required). The list refuses `0.0.0.0` (that lets nobody in) and `0.0.0.0/0`
     (that is the whole internet).
   - **The port:** any free port browsers open; it refuses those browsers block (6000 among them: *ERR_UNSAFE_PORT*)
     and suggests one.
   - **Ubuntu's automatic updates** may hold the package manager. The installer waits; after 10 minutes without
     progress it asks: keep waiting, stop the update for now, or stop the installation.
   - **Network names** (optional, No by default): looks up network names once reports are loaded (only AS numbers are
     sent, to PeeringDB and RIPEstat). Without them demo mode shows "Unlisted network"; later: `platform/manage/asn_registry.py 7` or Settings → Identify networks.
   - **Malware name lists** (optional, Yes by default): downloads MISP Galaxy, MITRE ATT&CK and MITRE CTID's KEV to
     ATT&CK mappings. If you skipped it, see [Malware name lists](#malware-name-lists-misp-galaxy-and-mitre-attck).
   - **Sign-up on the sign-in page:** *No* (the default, recommended) means only people an administrator invites
     (Admin → Users → Add a person); *Yes* lets anyone who can reach the page ask for an account, which waits for
     approval. The first administrator always signs up with the setup code either way.
   - **Passwords and keys you type** (the mailbox, MongoDB, tokens) cannot contain a single quote (`'`) or a line
     break, and no answer written to `.env` can contain `${`: the platform and the pipeline would read such a value
     differently. The installer says so as soon as you type one. If an existing MongoDB or mailbox password has one,
     change it where it is set and give the installer the new one.
5. **Open the address it shows** and create the first administrator (see [A6](#a6-the-first-administrator-security)).

Later updates: see [Updating](#updating). A `git pull` on its own is not enough.

**What the computer needs.** Before it asks anything, the installer checks three things and refuses anything else,
saying which one failed:

| | Accepted |
|---|---|
| Operating system | **Ubuntu 24.04 or later** only (Desktop or Server, on the computer, in a virtual machine or on WSL 2), read from `/etc/os-release`. Debian and systems based on Ubuntu are refused |
| Python | **3.12, 3.13 or 3.14**: the `python3` that will run Looking Glass (the one Ubuntu brings) |
| Processor | **x86_64** (Intel, AMD) or **aarch64** (64-bit ARM) |

The same check runs in `deploy/install.sh`, the pipeline's `deploy.sh` and `deploy/update_libraries.sh`. To run it on
its own: `python3 platform/deploy/safe_libraries.py check-machine`. The Python libraries are then installed only from the
lock files ([The libraries](#the-libraries-only-files-that-match-the-lock)).

The rest of this guide is the same installation by hand, plus background (access modes, HTTPS, firewall).

**MongoDB already on the computer?** The installer shows its version, port, state and whether it needs a login, and uses
it as it is: its configuration is never rewritten, a stopped one is started if you agree, and you give one of its
administrator accounts. A MongoDB with no login is accepted with a warning (turn on `authorization`); one in Docker
(a busy port) works the same way. Rows already in the reports database are skipped. Running the installer again keeps
MongoDB's port, data and administrator account: leave the MongoDB password empty and it is taken from the existing
`database/.env` (it stops with a clear message if there is none, and never writes an empty password).

Looking Glass has two parts, installed in this order:

1. **The Shadowserver database pipeline** (`../database`): fetches your Shadowserver report e-mails every day and
   loads them into MongoDB. Install it first: [../../database/README.md](../database/README.md).
2. **The Looking Glass platform** (this folder): reads that database and replays it on the two platforms.

Two setups are supported, with the same code:

- **A. Windows with WSL 2:** Ubuntu running inside Windows on an analyst's PC or laptop.
- **B. Ubuntu Desktop or Server:** Ubuntu 24.04 or later, on its own computer or in a virtual machine. Recommended for a permanent, shared installation. On Ubuntu Server, create the first administrator through an SSH tunnel (`ssh -L <your port>:127.0.0.1:<your port> user@server`, then open `http://localhost:<your port>`).

Throughout this guide, `<your port>` is the port you selected for Looking Glass: the guided installer's **Port**
question, or `deploy/install.sh --port`. It is written in `.env` as `LG_PORT`.

Security is described in [../docs/SECURITY.md](SECURITY.md). Steps marked **(security)** are part of the hardening and
must be done on every installation.

---

![The guided installer while it installs](media/screens/96-guided-installer-progress.png)

The **Details** box shows the newest log lines; the whole log is in `install-logs/`. For no logo movement use `./install.sh --no-animation`.

## What you need

| | |
|---|---|
| Countries | every country and territory (ISO 3166-1), chosen by continent then country; regions maps for about 200 of them, the rest drawn as one area |
| Operating system | Ubuntu 24.04 or later, Desktop or Server, with systemd (on the computer itself, in a virtual machine, or Ubuntu on WSL 2 on Windows 10/11) |
| Python | 3.12 or newer, with `venv` |
| MongoDB | 6 or newer, with authentication on, filled by the database pipeline |
| Shadowserver | your CSIRT's free Shadowserver reports (https://www.shadowserver.org/what-we-do/network-reporting/) delivered to a mailbox, or fetched with your Shadowserver API key |
| Mapbox | a free account and a public access token (`pk.…`) for the map: https://account.mapbox.com |
| Malpedia (optional) | an API token, so Malpedia joins the sources behind the "Look up" buttons |
| Name sources (no account needed) | MISP Galaxy, MITRE ATT&CK and MITRE CTID's KEV mappings: the installer downloads the first copies (public files on GitHub, about 60 MB to fetch, about 6 MB kept) and schedules a weekly refresh. Without internet the installation goes on without them |
| Memory / disk | **Minimum: 6 GB RAM** (up to about 50,000 records a day; more need more, see [How much memory](#how-much-memory)). Disk: `git clone` downloads about 70 MB (about 45 MB with `--depth 1`); the files take about 70 MB, the two Python environments about 115 MB more. MongoDB needs space for your reports |

## How much memory

**Minimum: 6 GB RAM** (up to about 50,000 records a day). Looking Glass is **one process with 8 threads**
(`gunicorn --workers 1 --threads 8`) shared by every user and role; it holds the report day (and the day before) and the
Executive portal's 7-day baseline in memory once. Adding workers would not help: each would hold its own copy. What
matters is **how many records your Shadowserver reports bring a day** (the Executive portal shows it). Measured on a
test installation with made-up data:

| Records a day | Web service (steady) | Web service (peak) | MongoDB | Server RAM: minimum | comfortable |
|---|---|---|---|---|---|
| 50,000 | 2.2 to 2.3 GB | 2.4 GB | about 1 GB | **6 GB** | 8 GB |
| 150,000 | 3.1 to 3.4 GB | 3.7 GB | about 1.5 GB | 8 GB | 12 GB |
| 300,000 (estimate) | about 5.5 GB | about 6 GB | about 1.5 GB | 12 GB | 16 GB |

The 300,000 row is an estimate (the web service grows about 1.3 GB per 100,000 records a day). Server figures add
Ubuntu (about 1 GB) and room for a large PDF or ZIP (up to about 0.4 GB). After your first week, `tools/resource_check.py`
prints what yours uses against `RESOURCE_WEB_MB` and `RESOURCE_MONGO_MB` (4096 each; raise for a large country). To use
less, lower `MGMT_PAST_RECORDS` (past records the Executive portal keeps in memory, 3,000,000 by default; older days
come from MongoDB) and set `ANALYST_DAY_KEEP` to `1` (3 by default).

## Who can reach Looking Glass: `ACCESS_MODE`

| `ACCESS_MODE` | Who can open the sign-in page | Use for |
|---|---|---|
| `local` (default) | this computer only | a single analyst workstation |
| `private` | this computer + the addresses / ranges in `VIEWER_NETWORKS` | an internal deployment behind an allow list |
| `public` | any address (`VIEWER_NETWORKS=any` means the same) | an internet-facing deployment, with HTTPS in front (B5) |

In every mode, everything behind the sign-in page needs an account with MFA, and other computers can only sign in
over HTTPS. For `private` and `public`, Caddy answers on the network and Looking Glass itself listens on this
computer only; the firewall must let Caddy's port through (A6, A7, B6).

**An internal site has Caddy in front.** For `private`, the guided installer offers a self-signed certificate (B4b) or
a certificate for a domain (B4a), both with Caddy in front. "No HTTPS" and a reverse proxy of your own are not
offered. An installation made earlier gets Caddy with one command, without the installer (B4c).

**An internet-facing site always uses HTTPS with Caddy in front.** For `public`, the guided installer offers one choice
only: a certificate for your domain (a free one, for example from Let's Encrypt, or a bought one), with Caddy in front
(B4a). Looking Glass itself never faces the internet.

---

## Where the database runs **(security)**

By default the installer puts MongoDB on the same computer, reached on 127.0.0.1 only. If your organisation already
runs MongoDB, the installer can use an **internal** MongoDB on another server of your network instead
(*Use an internal MongoDB on another server of your network*):

- **Internal only.** Its address must be a private one (10.x, 172.16 to 31.x, 192.168.x, or a name that resolves to
  one). A database on the internet is refused by the installer, the platform and the pipeline alike.
- **Encrypted.** The installer asks whether it accepts TLS (recommended) and for the CA that signed its certificate;
  the certificate and the server's name are always checked. Without TLS it goes on only after you confirm the link
  between the two servers is trusted (`MONGO_ALLOW_PLAINTEXT=1`).
- **A Looking Glass database.** It tests the login, then checks that the database has the Looking Glass structure
  (each report collection with its unique row index). A new, empty name is fine: the pipeline creates it. A database
  that holds something else is never written into: the installer offers to **create a new database for Looking Glass
  on that server**, or to **install MongoDB on this computer instead**.
- **Accounts.** Given an administrator account there, it creates the platform's read-only account and the pipeline's
  own account, as on one server. For a MongoDB run by someone else, `--print` on the account scripts (below) shows the
  commands for its administrator.

The settings are in [CONFIGURATION.md](CONFIGURATION.md#database) (`MONGO_HOST`, `MONGO_TLS`, `MONGO_TLS_CA_FILE`,
`MONGO_TLS_CERT_KEY_FILE`, `MONGO_ALLOW_PLAINTEXT`), with the certificate rules checked at installation, before every
update, on every pipeline run and once a day.

### MongoDB on another computer: the certificate

The reports database is never on the internet: Looking Glass accepts a MongoDB on another computer only at a private
address. Inside your own network, a self-signed certificate is fine: it encrypts the connection and is checked like any other.

**Make the certificate (on the MongoDB server).** Replace 10.0.0.5 with the address Looking Glass uses for the server
(`MONGO_HOST`). For a name, use `subjectAltName=DNS:mongo.example.org` instead.

```
openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
  -keyout mongo.key -out mongo.crt \
  -subj "/CN=mongo.example.org" \
  -addext "subjectAltName=IP:10.0.0.5"
cat mongo.crt mongo.key > /etc/mongodb/tls/mongo.pem
cp mongo.crt /etc/mongodb/tls/ca.pem
chown mongodb: /etc/mongodb/tls/mongo.pem && chmod 600 /etc/mongodb/tls/mongo.pem
```

An EC key works too: `-newkey ec -pkeyopt ec_paramgen_curve:P-256`.

**Which file goes where.** On the MongoDB server, `mongod.conf`:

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

MongoDB 8 needs `CAFile` whenever TLS is on. Leave out `allowConnectionsWithoutCertificates` only when clients must
present a certificate signed by that CA. Restart mongod after the change.

On the Looking Glass computer, copy only `mongo.crt` (never `mongo.key`) and set in `.env` (the guided installer asks
for these):

```
MONGO_HOST=10.0.0.5
MONGO_PORT=<your port>
MONGO_TLS=1
MONGO_TLS_CA_FILE=/etc/looking-glass/mongo-ca.pem
# only when mongod.conf requires client certificates:
MONGO_TLS_CERT_KEY_FILE=/home/<service user>/mongo-client.pem
```

For a client certificate: make a key and certificate signed by the CA in `CAFile` and put both in one file. Then
`chmod 600` the file and `chown` it to the service's user.

**Check it.**

```
mongosh --tls --tlsCAFile /etc/looking-glass/mongo-ca.pem --host 10.0.0.5 --port <your port>
python3 platform/deploy/mongo_tls_check.py
```

With a client certificate, add `--tlsCertificateKeyFile <file>` to `mongosh`. `mongo_tls_check.py` exits 0 when
nothing stops, and prints each warning with its fix ([TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate)).

## A. Windows with WSL 2

### A1. WSL with systemd and mirrored networking
1. In an **administrator** PowerShell, install WSL with Ubuntu:
   ```powershell
   wsl --install -d Ubuntu-24.04
   ```
2. In Ubuntu, make sure systemd is on (the default on new installs). `/etc/wsl.conf` must contain:
   ```ini
   [boot]
   systemd=true
   ```
3. Give WSL the same network address as Windows. In `%UserProfile%\.wslconfig` on Windows:
   ```ini
   [wsl2]
   networkingMode=Mirrored
   ```
   Then restart WSL from PowerShell with `wsl --shutdown`, and open Ubuntu again.

With mirrored networking your Windows browser opens Looking Glass at `http://localhost:<your port>`.

**Opening it by this computer's own name or address, on this computer.** With mirrored networking, Windows reaches a
service in WSL by `localhost` only: `https://<this computer's name>:<your port>` or its network address times out on
this computer itself (other computers are not affected). To use the name here too, add to the same `.wslconfig`, then
`wsl --shutdown` (every WSL distribution stops for a moment):
```ini
[experimental]
hostAddressLoopback=true
```
Only WSL needs this.

### A2. Get the code, then the database
Clone the repository into your home folder; both parts are installed from it:
```bash
sudo apt update && sudo apt install -y git
cd ~ && git clone https://github.com/anonghosty/looking-glass.git looking-glass
```
Then install MongoDB and the Shadowserver pipeline from its `database` folder as described in
[../../database/README.md](../database/README.md), and let it load your reports once (`shadowserver run`).
Looking Glass needs at least one day of reports to show.

### A3. Install the platform
```bash
sudo apt install -y python3-venv python3-pip curl openssl
sudo apt install -y age   # optional
cd ~/looking-glass/platform
deploy/install.sh
```
`deploy/install.sh` checks Python, creates the virtual environment (`.venv`), installs the packages, creates `.env`
from `.env.example` (mode 600) and the private `data/` folder, and writes the service file `deploy/looking-glass.service`
for your user and folder. Run it as your own user, never as root.

Then fill in `.env` (all settings: [CONFIGURATION.md](CONFIGURATION.md)):
```bash
nano .env
```
At least: `MONGO_USER` / `MONGO_PASSWORD` (the account the pipeline created, replaced by a read-only one in A5),
`MAPBOX_TOKEN`, and `COUNTRY` (your country's two-letter code, for example `KE`, `NG`, `SN`, `ZA`).

### A4. The service and its timers **(security)**
The service listens on 127.0.0.1 only and runs sandboxed (writes only to `data/`). With `.env` filled in, run the
installer again; it ends by installing every unit and asks for your sudo password once, for the unit files only:
```bash
deploy/install.sh
```
That step is `deploy/service_unit.py install --all --add-missing`: it shows each unit file, then installs and starts
the web service, the unusual-activity timer, the organisational patterns timer and the update helper's path unit (the
connectors timer stays opt-in: [CONNECTORS.md](CONNECTORS.md)). It ends with each timer enabled, active and with its
next run, or names the one that is not, with its fix. Running it again changes only what is missing or out of date.

To leave a unit to yourself, add its switch (kept in `.env` as `LG_SKIP_UNITS`, so updates leave it out too):
`--skip-web`, `--skip-unusual`, `--skip-hostpat`, `--skip-update-helper`, or `--skip-units` for all of them.

Check that it runs, and on 127.0.0.1:`<your port>` only:
```bash
systemctl status looking-glass --no-pager | head -5; ss -ltn | grep <your port>; curl -s localhost:<your port>/healthz
deploy/service_unit.py health          # ok for the service and each timer
```
After changing the code or `.env`, restart it without sudo with `deploy/reload.sh`.

The service may read its code but never change it: the folder is read-only for it except `data/`, and nothing in
`data/` may be run as a program.

**Keeping WSL running:** WSL stops when nothing from Windows uses it. For an always-on screen, start it at Windows
logon with a Task Scheduler task: trigger *At log on*, action `wsl.exe`, arguments
`-d Ubuntu-24.04 --exec sleep infinity`, and tick "Run whether user is logged on or not".

### A5. Read-only database account **(security)**
Looking Glass only reads the database. Give it an account that cannot write:
```bash
.venv/bin/python deploy/create_readonly_db_user.py && deploy/reload.sh
```
The script uses the administrator account in `.env` once, creates `lookingglass_ro` with read access only, checks
that it cannot write, and puts it in `.env`. The old file, `.env.before-readonly`, holds the administrator password:
when the database pipeline is next to the platform, the script moves that account to
`/etc/looking-glass/mongo-admin.env` (readable only by root; it asks for your sudo password) and removes the copy.
Otherwise, move the copy off the computer.

The pipeline gets its own account too, with a role of its own on its database only (in the database folder):
```bash
./create_pipeline_db_user.py
```
The role (`lookingglass_pipeline_on_<database>`) lets the pipeline read, add, change and delete report rows and create
collections and indexes, but not drop or rename them, and nothing on any other database. The script checks those
rights with the new account before it changes `.env`, and keeps the administrator account in
`/etc/looking-glass/mongo-admin.env`, never in the project folders where the programs' own Linux user could read it (`sudo cat` it when you need it). The installer does all of this. When MongoDB
runs on another server, run by someone else, add `--print` to either script: it shows the commands for that server's
administrator to run, and they give you the password for `.env`. Their own account is never needed or changed.

### A6. The first administrator **(security)**
On the computer itself (your Windows browser counts), open `http://localhost:<your port>`:
1. Click **Let's get started**. It asks for the one-time **setup code**: in a terminal, in the platform folder, run
   `cat data/setup_code` (the installer printed this command). It proves you can reach the server itself, works
   once, and is deleted when the administrator exists.
2. Enter your full name, organisation, email, country, a user name and a strong password.
3. Scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS...) and type the code it shows.
4. Keep the 8 recovery codes offline. Never paste them, or the key, into chat or email.

This first account is the administrator. Colleagues then use **Create an account** on the sign-in page, and you
approve them in **Admin → Users** with a role (external, analyst or admin; [USER_GUIDE.md](USER_GUIDE.md)).

If every administrator is ever locked out, use the command line on the computer:
```bash
manage/manage_users.py add YOURNAME --admin
```

### A7. Windows firewall **(security)**
With mirrored networking two firewall layers decide whether other computers reach `<your port>`: the Windows Defender
Firewall and the Hyper-V firewall for WSL. If only this computer uses Looking Glass, make sure no rule opens
`<your port>`. In an **administrator** PowerShell, list them:
```powershell
Get-NetFirewallRule -Enabled True -Direction Inbound | Where-Object { ($_ | Get-NetFirewallPortFilter).LocalPort -contains '<your port>' } | Select DisplayName, Profile
```
```powershell
Get-NetFirewallHyperVRule | Where-Object { $_.LocalPorts -contains '<your port>' } | Select Name, DisplayName, RemoteAddresses
```
Disable any you find with `Disable-NetFirewallRule -DisplayName "<name>"` and
`Get-NetFirewallHyperVRule | Where-Object DisplayName -eq "<name>" | Remove-NetFirewallHyperVRule`.
Keep untrusted networks (hotel, mobile hotspot) on the **Public** profile.

For other screens on WSL (A8), the Hyper-V firewall blocks every port by default: `<your port>` reaches WSL only with a
Hyper-V rule for it, and with the Windows Defender Firewall allowing it on the profile of your network. On Ubuntu
installed directly, only `ufw` (or your own firewall) decides.

### A8. Other screens (optional)
To show Looking Glass on a TV, wall screen or colleagues' computers:
1. **HTTPS:** `deploy/make_tls_cert.sh` makes a certificate for this computer's names and addresses, switches the
   service to HTTPS and prints its SHA-256 fingerprint. Make every screen trust it:
   - **Check first:** view the certificate on the warning page and compare its SHA-256 fingerprint with the script's.
     Trust it only if they match. Get that fingerprint from the person who ran the script in person or by phone, never
     by e-mail or chat: a message can be changed on the way.
   - **Windows:** copy `data/tls/cert.pem` to the screen as `looking-glass.crt`, double-click, Install Certificate,
     Local Machine, "Trusted Root Certification Authorities".
   - **macOS:** double-click to add it to the System keychain, open it, set Trust to "Always Trust".
   - **Ubuntu:** `sudo cp cert.pem /usr/local/share/ca-certificates/looking-glass.crt` then `sudo update-ca-certificates`.
     Firefox keeps its own list: Settings, Certificates, View Certificates, Authorities, Import.

   A certificate from your organisation's CA can replace the two files in `data/tls/`.
   **Never click past a certificate warning for Looking Glass.** A warning on a screen that already trusts the
   certificate means something is wrong: stop and tell the administrator.
   The certificate is named after the first name you give (`deploy/make_tls_cert.sh lookingglass.example.org`), else this
   computer's name; never after the product, so internet scanners cannot list installations by it. Run the script again to
   replace a certificate an older version named "Looking Glass" (the old pair is kept in `data/tls/previous-<time>/`).
2. **Listen on the network:** `deploy/install.sh --network`, then the A4 commands and `sudo systemctl restart looking-glass`.
3. **`.env`:** `ACCESS_MODE=private` with `VIEWER_NETWORKS=<screen address or range>` (for example `192.168.10.0/24`),
   or `ACCESS_MODE=public`; other host names go in `ALLOWED_HOSTS`. Then `deploy/reload.sh`.
4. **Firewall:** open `<your port>` to those screens only, on the **Private** profile, in both layers (administrator PowerShell):
   ```powershell
   New-NetFirewallRule -DisplayName "Looking Glass (screens)" -Direction Inbound -Protocol TCP -LocalPort <your port> -RemoteAddress <screen-address> -Profile Private -Action Allow
   ```
   ```powershell
   New-NetFirewallHyperVRule -Name LookingGlassScreens -DisplayName "Looking Glass (screens)" -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts <your port> -RemoteAddresses <screen-address> -Action Allow
   ```
5. **On the screen:** open `https://<computer-name>:<your port>` and sign in. For a public screen use an **external**
   account (always masked) or set `PUBLIC_DEMO=1`, and tick **Stay signed in** (5 days).

---

## B. Linux server (Ubuntu)

Ubuntu 24.04 or later only, with Python 3.12, 3.13 or 3.14 on x86_64 or aarch64 (see *What the computer needs* above).

### B1. System and database
```bash
sudo apt update && sudo apt install -y python3-venv python3-pip git curl openssl ufw
sudo apt install -y age   # optional
sudo adduser --system --group --home /opt/looking-glass lookingglass     # a dedicated service account
sudo -u lookingglass -H git clone https://github.com/anonghosty/looking-glass.git /opt/looking-glass/src   # the code
```
Install MongoDB and the pipeline from `/opt/looking-glass/src/database` ([../../database/README.md](../database/README.md)). Keep
`net.bindIp: 127.0.0.1` and `security.authorization: enabled` in `/etc/mongod.conf`. If MongoDB runs on another
server, allow only this server to reach it, and use TLS for MongoDB.

### B2. Platform
```bash
sudo -u lookingglass -H bash -c 'cd /opt/looking-glass/src/platform && deploy/install.sh'   # the code is from B1
sudoedit /opt/looking-glass/src/platform/.env          # MongoDB, MAPBOX_TOKEN, COUNTRY (CONFIGURATION.md)
```

### B3. Service **(security)**
`install.sh` wrote `deploy/looking-glass.service` for the `lookingglass` user and the folder above, listening on
127.0.0.1 only: the reverse proxy (B5) is the only thing that talks to it. The `lookingglass` account has no sudo, so
the units are not installed yet. With `.env` filled in, install them from your own account (as in A4; `LG_SKIP_UNITS`
in `.env` leaves units out). Everything but the root steps runs as `lookingglass`:
```bash
cd /opt/looking-glass/src/platform
sudo .venv/bin/python deploy/service_unit.py install --all --add-missing --as-user lookingglass --name looking-glass --yes
sudo -u lookingglass .venv/bin/python deploy/service_unit.py health
systemd-analyze security looking-glass --no-pager | tail -1
```
As in A4, the service may read its code but write only in `data/`, and nothing in `data/` may be run as a program.

### B4. Accounts and database **(security)**
```bash
sudo -u lookingglass .venv/bin/python deploy/create_readonly_db_user.py && sudo systemctl restart looking-glass
```
Create the first administrator: read the setup code on the server (`sudo -u lookingglass cat data/setup_code` in the
platform folder), then open `http://localhost:<your port>` in a browser on the server, or tunnel to it over SSH
(`ssh -L <your port>:127.0.0.1:<your port> you@server`, then open `http://localhost:<your port>` on your computer), or, once the reverse
proxy below is set up, its HTTPS address; choose **Let's get started** and type the code. Or on the command line:
```bash
sudo -u lookingglass manage/manage_users.py add YOURNAME --admin
```

### B4a. HTTPS with a certificate bought for a domain **(security)**
The recommended way for an internet-facing site, and the guided installer's first choice for it (HTTPS: "A
certificate bought for a domain name"). You need the domain (for example `lookingglass.example.org`), the certificate
your provider sent, its private key (without a passphrase) and, usually, a file of intermediate certificates.

The installer checks them before anything is installed, and installs nothing if a check fails:

| Check | Refused when |
|---|---|
| key | it is not the certificate's own key, is protected by a passphrase, or is weaker than RSA 2048 / EC 256 bits |
| domain | the certificate does not name the domain (a wildcard `*.example.org` covers one label) |
| dates | it has expired or is not valid yet (fewer than 30 days left is said, not refused) |
| chain | it does not verify against the trusted roots, even with the intermediate certificates given |
| DNS | (a note only) the domain does not point to an address of this computer; nothing is asked of an outside service |

Then it copies the certificate, chain and key into `platform/data/tls/` (the key readable only by Looking Glass's user)
and puts **Caddy** in front: Caddy answers on port 443; Looking Glass listens only on this computer (`127.0.0.1`, a
port between 5000 and 5099), so a few deliberately slow connections can never hold it up.

- `deploy/caddy_front.sh` installs Caddy from its signed package repository (key accepted only with fingerprint
  `65760C51EDEA2017CEA2CA15155B6D79CA56EA34`), gives it a root-owned copy of the certificate in
  `/etc/caddy/looking-glass/`, and writes `/etc/caddy/Caddyfile`. A Caddyfile you wrote is never replaced: the installer stops and says so.
- Caddy fetches no certificate of its own, has no admin endpoint, reads each request under time limits (headers within
  10 seconds), speaks HTTP/1.1 and HTTP/2 over TCP only, and names itself in no answer.
- Its service is locked down (drop-in `caddy.service.d/looking-glass.conf`), kept within 1 GB of memory and 512
  processes, staples no OCSP answer (it never calls the certificate authority), and a firewall table of Looking Glass's
  own (`inet lg_caddy`, nftables) lets it send only to this computer and holds each address to 100 connections
  (`deploy/caddy_front.sh setup --conn-limit N` changes it). Its security updates install by themselves.
- It reaches Looking Glass over HTTPS, checking its certificate for the domain.
- The installer opens 443 in `ufw` when active, checks `https://lookingglass.example.org` through Caddy as a browser would,
  and records the installation in the audit log. Point the domain's DNS record at the server's public address.

**Renewal:** the bell warns administrators 30, 14 and 3 days before the certificate expires. Install the renewed one
as Looking Glass's user; the same checks run first, the previous pair is kept in `data/tls/previous-<time>/`, the
service reloads and the site is checked again:
```bash
manage/install_cert.sh lookingglass.example.org new.crt new.key ca-bundle.crt
manage/install_cert.sh --check lookingglass.example.org new.crt new.key ca-bundle.crt   # the checks only
manage/install_cert.sh --status                                                       # domain, days left
```
When Caddy is in front, `manage/install_cert.sh` also copies the renewed certificate to Caddy (it asks for sudo once)
and checks the site on Caddy's port.

### B4b. HTTPS on an internal network: a self-signed certificate, with Caddy in front **(security)**
The guided installer's first choice for `private`. It makes a certificate for this computer's names and current
addresses (`deploy/make_tls_cert.sh`), then puts Caddy in front as in B4a with `deploy/caddy_front.sh setup --internal`:
Caddy answers on the port people use, for any name or address, with that certificate; Looking Glass listens on
`127.0.0.1` only and Caddy checks it under the server's own name (the first name in the certificate that is not
`localhost`). Everything else is as in B4a. Trust the certificate on each screen after checking its SHA-256 fingerprint (A8).

The browser trusts the certificate only for what it lists, so keep the address stable:
- **A fixed address** (DHCP reservation or static, from IT): people type it, for example `https://10.20.0.15:8999`.
- **A name in your organisation's DNS** (better): ask IT for a record such as `lookingglass.example.internal` at the
  fixed address, then run `deploy/make_tls_cert.sh lookingglass.example.internal` (it runs `sudo deploy/caddy_front.sh
  sync`). The server's own `/etc/hosts` does not help; without IT's DNS use each screen's hosts file
  (`C:\Windows\System32\drivers\etc\hosts` on Windows). A name and a trusted certificate are also what passkeys need (Security → Sign-in check).
- **A laptop that moves networks:** an address the certificate does not list gets a warning: use its name, or make the certificate again.

**A new address or name:** make the certificate again; it gives it to Caddy (sudo may ask for your password):
```bash
deploy/make_tls_cert.sh
```
When sudo cannot be used or the hand-over fails it says `NOT FINISHED` and exits with code 3: run
`sudo deploy/caddy_front.sh sync` at once, because until then visitors get an error (502). An organisation's own
certificate authority works the same way: put its certificate in `data/tls/` and add `--ca-bundle` when you run setup.

### B4c. Caddy in front of a running installation **(security)**
An installation made before Caddy was part of the installer answers the network itself. The administrators' bell says
so every day, and Settings → Task monitor shows it in **In front of Looking Glass**. On the server, in the platform folder:
```bash
sudo deploy/caddy_front.sh adopt
```
It reads the installation (`.env`, address and port, the certificate in `data/tls/`), says what will change and asks once:
- **Same port:** Caddy takes the port people use; Looking Glass moves to `127.0.0.1` on a port of its own (5000 to 5099).
- **Same certificate:** an internal installation keeps its own (or gets one made); a public one needs its domain's
  certificate first (`manage/install_cert.sh`, B4a); a self-signed one is refused.
- **`.env`:** `TRUST_PROXY=1` and `LG_PORT` (the new port). Accounts, settings and data do not change.
- **Copies first:** the service file and `.env` go to `backups/caddy-adopt-<time>/`; if a step fails, everything is put back.
- **Refused, nothing changed:** a Caddyfile someone else wrote, and an installation set to `local`.

Caddy comes from its signed repository and is set up as in B4a and B4b. The change or a failed attempt is in the audit
log; running it again says Caddy is already in front. To undo: copy the two backup files back, run
`sudo deploy/caddy_front.sh remove`, then `sudo systemctl daemon-reload && sudo systemctl restart looking-glass`.

### B5. HTTPS with a reverse proxy **(security)**
**Caddy** (simplest: it gets and renews certificates by itself when the name is reachable from the internet; on an
internal network use your CA or `tls internal`). In `/etc/caddy/Caddyfile`:
```
lookingglass.example.org {
    reverse_proxy 127.0.0.1:<your port>
    encode gzip
}
```
**nginx** alternative:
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
In `.env`:
- `TRUST_PROXY=1`: the real client address and `https` come from the proxy's headers, so session binding, address checks and Secure cookies work. The proxy **must** send `X-Forwarded-For` (Caddy does by itself; for nginx keep the `proxy_set_header` lines above): a request without it is refused with a plain "Bad Request." page ([Troubleshooting](TROUBLESHOOTING.md#every-page-says-only-bad-request-and-the-journal-says-a-request-did-not-carry-x-forwarded-for)). The headers are believed only from a proxy on this computer. With `TRUST_PROXY=1`, an SSH tunnel to `<your port>` is refused too: use the proxy's address. **One proxy, on this computer:** Looking Glass takes the **last** address in `X-Forwarded-For` (the one your proxy added) and the last `X-Forwarded-Proto`, so a proxy that appends to what the visitor sent (nginx's `$proxy_add_x_forwarded_for`) still gives the real address, never a forged `127.0.0.1`. With two proxies in a row (a CDN or load balancer in front of nginx), have the outer one's address replace the header at the inner proxy (nginx `real_ip` module), or the sign-in limits and session binding will see that proxy, not your visitors;
- `ALLOWED_HOSTS=lookingglass.example.org`;
- `ACCESS_MODE=private` with `VIEWER_NETWORKS=` your CSIRT's address ranges, or `ACCESS_MODE=public` for an internet-facing site.

Then `sudo systemctl restart looking-glass`.

**Strict-Transport-Security.** Looking Glass sends it itself over HTTPS, behind the proxy too: one year, `HSTS_MAX_AGE` in
seconds; `HSTS_INCLUDE_SUBDOMAINS=1` and `HSTS_PRELOAD=1` only if every name under the domain is on HTTPS for good.
The nginx line above may stay.

**Requests per person.** `HEAVY_PER_USER` and `HEAVY_PER_MINUTE` limit heavy views ([CONFIGURATION.md](CONFIGURATION.md)).
At the proxy: nginx `limit_req_zone $binary_remote_addr zone=lg:10m rate=20r/s;` in `http {}` and
`limit_req zone=lg burst=60 nodelay;` in the `location`; for Caddy, the `rate_limit` plug-in.

### B6. Firewall
```bash
sudo ufw default deny incoming && sudo ufw allow OpenSSH
sudo ufw allow from 10.20.0.0/24 to any port 443 proto tcp     # your CSIRT network only (or: sudo ufw allow 443/tcp)
sudo ufw enable
```
`<your port>` and MongoDB's port stay closed to the network.

---

## After installing (both setups)

If you said yes to **Check the installation at the end**, the installer has already run these and lists each result
by name: the pipeline's setup (`database/check.sh`), the platform's libraries (`tests/check_libraries.py`) and
environment (`tools/envcheck.sh`), the security self-test (`security_testing/security_retest.py`), and the installed
code against the release's file list (`deploy/verify_install.py`, and `deploy/verify_install.py --links-only`, the
start check the service runs before every start). In a git checkout it also checks the release's signature
(`deploy/verify_install.py --fetch`); otherwise it says NOT RUN. The installer never runs the test suite. Otherwise,
run them now:

1. Check the security protections (about 10 minutes); it must end with **ALL PASSED**. It creates and removes its own
   self-test accounts, signs in and out, and writes audit entries; it changes none of your data. It refuses to run
   without `LG_LIVE_RETEST=1`:
   ```bash
   LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
   ```
2. Check the pipeline's setup, the platform's environment and the installed code (all read only):
   ```bash
   ../database/check.sh
   tools/envcheck.sh
   deploy/verify_install.py
   ```
   The full test suite (`tests/run_all_checks.sh`) runs only on a test system with made-up data, never on a live
   server ([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).
3. Open Looking Glass, sign in, and open **Settings** to choose your country and constituency ([USER_GUIDE.md](USER_GUIDE.md)).
4. Build the network-name registry for your country (company names instead of AS numbers):
   ```bash
   .venv/bin/python manage/asn_registry.py 7
   ```
5. In your Mapbox account, restrict the token to your site's address.
6. Make a backup key on your own computer and put its public half in `backup_public_key`, then back up
   (`manage/backup.sh`: the archive is encrypted to it) and copy the archive off the computer
   ([OPERATIONS.md, Backups](OPERATIONS.md#backups)).
7. Put the server's disk on an encrypted volume (LUKS; BitLocker for Windows with WSL): MongoDB does not encrypt its
   files ([OPERATIONS.md, Encryption at rest](OPERATIONS.md#encryption-at-rest)). **Settings → Task monitor** shows
   whether it is. Day-to-day running: [OPERATIONS.md](OPERATIONS.md).

## Malware name lists (MISP Galaxy and MITRE ATT&CK)

The guided installer asks **Download the public lists that explain malware names now?** (Yes by default).

- **What they give:** MISP Galaxy (Malpedia, Botnet and Tool clusters) and MITRE ATT&CK (malware and tools) explain
  names that neither the researchers nor Malpedia explain ("Also described by" on every card). ATT&CK also gives the
  techniques shown on reports, advisories and CVE cards, and MITRE CTID's KEV to ATT&CK mappings give the techniques
  of known exploited CVEs.
- **What is downloaded, from where:** public files from `raw.githubusercontent.com` and one repository listing from
  `api.github.com`; the largest, ATT&CK Enterprise, is about 55 MB. Only small indexes are kept
  (`data/names_misp_galaxy.json`, `data/names_attack.json`, `data/attack_kev.json`). Nothing about your reports is sent.
- **Without them:** a name that neither the researchers nor Malpedia explain shows "No definition yet", and no
  ATT&CK techniques are shown. Everything else works.

**If you skipped it at installation**, download them and schedule the weekly refresh (Mondays 04:17), from the
`platform` folder:
```bash
manage/fetch_offline_names.py --force --schedule
```
**To refresh them by hand** (the weekly refresh does it on its own):
```bash
manage/fetch_offline_names.py --force     # download now
manage/fetch_offline_names.py --status    # what is installed, when, which versions
```
Administrators can also refresh from the Research page (**Refresh sources**). More in
[OPERATIONS.md, Offline name sources](OPERATIONS.md#offline-name-sources-datanames_misp_galaxyjson-datanames_attackjson).

## The libraries: only files that match the lock

Python libraries are installed from **lock files**: `platform/requirements.lock`, `database/requirements.lock` (and
`docs/requirements.lock`). A lock names every library at one exact version with the sha256 value of every file.
`requirements.txt` holds the ranges people edit; the lock is made from it on purpose, never during an installation
([OPERATIONS.md, Updating the libraries on purpose](OPERATIONS.md#updating-the-libraries-on-purpose)). Everything
installs through `platform/deploy/safe_libraries.py` (the pipeline keeps a copy beside its `deploy.sh`): the guided
installer, `deploy/install.sh`, the pipeline's `deploy.sh` and `deploy/update_libraries.sh`.

### Where the files come from

Tried in this order; **every file from every source is checked against this folder's lock**:

1. **PyPI.**
2. **The library repository:** [github.com/anonghosty/looking-glass-libraries](https://github.com/anonghosty/looking-glass-libraries),
   `looking-glass-libraries-<release>.tar.gz` (Python 3.12, 3.13, 3.14; x86_64, aarch64), used when PyPI has no
   matching file. The release is the newest tag (`git describe --tags`), or without git the first heading of
   `CHANGELOG.md` (`## 2026-11-28 (2)` is `v2026.11.28.2`); `## Unreleased` names none, so this source is skipped.
3. **The local copy:** `~/looking-glass/libraries/<release>/platform/` and `.../database/` with a `SHA256SUMS` file,
   kept read-only for the last 2 releases and left out of the encrypted backups. Without internet, unpack the
   release's `looking-glass-libraries-<release>.tar.gz` there and run the installer.

Only ready-built files (wheels) are used, never source packages that would have to be built. The new environment is
built **beside** the running one (`.venvs/`), and `.venv` switches only when every file matched, installed and loads.
Until then the running installation is untouched.

### On a slow connection

The installer shows one live line per download. Under about 50 KB/s for 30 seconds it says so once. A failed download
(no data for 60 seconds) is retried three times (`retrying (1 of 3)`), then the next source. When none had the file it
stops with `The download failed for: <library> (<reason>)` and changes nothing: run it again on a steadier connection.

### When a library file does not match

A file whose sha256 value is not in the lock is **refused** (it may have been tampered with on the way or at its source).

- A warning shows the library, version, source, the expected and the received sha256; the next source is tried.
- If no source matches it stops with **"Nothing was changed"**: the running environment stays as it was.
- It is recorded in `suspected-packages.json` and `suspected-packages.txt` (top of the Looking Glass folder for the
  guided installer, else `platform/` or `database/`), the installer's log, and, after a restart, the **audit log**
  (System tab: "Library file refused") and the **administrators' bell**. The last screen says so too.
- A library listed in no lock is refused too.

### Reporting suspected library files

Keep `suspected-packages.txt` and report it privately: on GitHub, **Security → Report a vulnerability** in the
[Looking Glass repository](https://github.com/anonghosty/looking-glass/security), or as `.github/SECURITY.md` describes.
It holds library names, versions, sources and hashes only. Do not delete the report until it has been looked at.

## Updating

Something stopped working after an update? See
[TROUBLESHOOTING.md, Install and update](TROUBLESHOOTING.md#install-and-update).

### Updating from Settings

An administrator can update from **Settings → Update**: a backup, the release checked against the maintainer's
signature, its libraries, a restart and a health check, with the previous release put back if a step fails
([USER_GUIDE.md](USER_GUIDE.md#update)). It needs the update helper, installed once on the server, in the platform
folder, as the installation's user:

```bash
deploy/update_helper.sh install       # asks for sudo; installs <service>-update.path and <service>-update.service
deploy/update_helper.sh status        # whether it is installed, and the last run
```

The helper runs as that user, never as root, and may change only the Looking Glass folder. Backups need the backup key,
as for `manage/backup.sh` ([OPERATIONS.md](OPERATIONS.md#backups)); without it the update stops before changing
anything. To update by hand instead, follow the steps below.

### Updating by hand

One command, in the platform folder as the installation's user (never root):

```bash
deploy/update.sh                     # to the newest release; or: deploy/update.sh vYYYY.MM.DD
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py && tools/envcheck.sh   # never the full test suite on a live server
```

- On a git checkout, `deploy/update.sh` runs the same update as Settings → Update (`deploy/update_run.py --update`): only a release on
  GitHub, newer than the installed one, with a tag signed by the maintainer's key; backup first, then code,
  libraries, reload, health check, and the previous release put back if a step fails. It never runs `git pull`.
- Then, in one sudo, `deploy/service_unit.py install --all`: out-of-date unit files are replaced, missing ones added
  and started. Units in `LG_SKIP_UNITS` (`.env`) are never added; `deploy/update.sh` takes the same `--skip-*`
  switches for one run.
- A folder from a release file (no git, for example the "Source code" archive) becomes a git checkout on its first
  update from Settings → Update (`deploy/update.sh` refuses it and changes nothing), only when every file the signed release tracks is there exactly as released; a changed file stops it before
  anything changes, naming the file. A file the release adds that is already there is named and never overwritten.
  A server on an older release: see *One-time steps* below.
- `security_testing/security_retest.py` is the security self-test (step 1 of *After installing*) and refuses to run
  without `LG_LIVE_RETEST=1`. `tools/envcheck.sh` reads only.

**The unit files.** An update cannot copy unit files into the system (that needs sudo), so it ends by naming each one
out of date or MISSING (web service, unusual-activity, organisational patterns and connectors workers with their
timers, update helper with its path unit). The bell and **Security → Service files** name them too. Then, in the
platform folder as the installation's user:

```bash
deploy/update.sh --units-only                    # shows every change, asks once, one sudo for every unit, then health
```

Or: `deploy/service_unit.py install --all --dry-run` (writes nothing), `deploy/service_unit.py install --all` (asks
once), `deploy/service_unit.py health` (ok for each unit; ERROR names what to do). A new unit (for example the
organisational patterns timer, `hostpat_worker.py` hourly) is written, enabled, started and checked; the connectors
timer stays opt-in ([CONNECTORS.md](CONNECTORS.md)); until the patterns worker has run once its card says "No pattern
day yet". `install --all` keeps old files in `backups/service-<time>/`. `deploy/service_unit.py check --all` only
compares. For "skipped due to exec condition" see [TROUBLESHOOTING.md](TROUBLESHOOTING.md#skipped-due-to-exec-condition).

`deploy/update_libraries.sh` checks the computer, builds new environments beside the running ones from the locks, runs
`tests/check_libraries.py` (its line names a failing library), and leaves an unchanged environment alone. If it
stops, nothing changed: see [When a library file does not match](#when-a-library-file-does-not-match).

**A `git pull` on its own is not an update.** Until `deploy/update_libraries.sh` and `deploy/reload.sh` have run, the
service may not start (`activating (auto-restart)`, exit status 3). Run both in the platform folder as Looking
Glass's user.

**Old files are moved aside.** A code file an earlier release shipped and this one does not is moved to
`backups/stale-<date>-<time>/` under the same path; the update names each file and `moved.log` lists them. Nothing is
deleted: move a file back to restore it. Your own scripts and files Looking Glass never shipped stay; the update names
each. Your data, `.env`, Python environments, logs, backups, certificates and report
folders are never touched. `LG_KEEP_STALE=1` lists what would move and leaves everything. If the release's list is
missing or looks wrong, nothing is moved. A first update from a release with no history list moves nothing and names
the files the new release does not list.

### One-time steps when updating from an older release

**From v2026.12.11 or earlier:** Settings → Update cannot update it. Once, as the installation's user: on git,
`deploy/update.sh`; from a release file, unpack it over the folder, then `deploy/update_libraries.sh` (it also sets
`data/` back to 700), `deploy/reload.sh` and `deploy/service_unit.py install --all`. Then Settings → Update works.

**Coming from an older release.** `deploy/update.sh` installs the update helper and the timers by itself. Do these by
hand once, when your installed release is older than the one named:

- Older than 2026-11-25, open to the internet: before you update, tell your users that their next sign-in asks them to
  register two passkeys and needs the site's host name, not its IP address.
- Older than 2026-11-25, using connectors: `deploy/connectors_timer.sh install` (platform folder).
- Older than 2026-11-25, a `private` installation: run the guided installer (`./install.sh`) again with the same
  answers, to put Caddy in front.
- Older than 2026-11-23, a public installation with a bought certificate: run the guided installer (`./install.sh`)
  again with the same answers.

An update names what else it needs. Do these once when they apply.

- **Service files** (platform folder, installation's user, never root): `deploy/service_unit.py install --all --dry-run`,
  then `deploy/service_unit.py install --all` (asks once for sudo), then `deploy/service_unit.py health`. This also
  gives the pattern worker its hourly run. Your `sudo systemctl edit` additions are kept; `python3 deploy/service_unit.py check` needs no sudo.
- **Start of work:** off until set in Settings → Country ([USER_GUIDE.md](USER_GUIDE.md#7-settings-administrators)).
- **Caddy:** run `sudo deploy/caddy_front.sh update` once (`http://` then opens the `https://` page; it puts the old
  configuration back if a step fails). To write the current option name `tls_trust_pool`, run
  `sudo deploy/caddy_front.sh sync` (internal) or `setup` again; or only that line:
  ```bash
  sudo cp -p /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-trust-pool
  sudo sed -i 's/tls_trusted_ca_certs /tls_trust_pool file /' /etc/caddy/Caddyfile
  sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo systemctl restart caddy
  ```
  An older internal or public installation without Caddy keeps working (the bell reminds daily): run the guided
  installer again with the same answers, or use B4c. A public one on a self-signed certificate or its own proxy needs a
  certificate for its domain first.
- **Pipeline check:** `./check.sh` in the database folder (read only). The full test suite runs on a test system only
  ([OPERATIONS.md](OPERATIONS.md#checking-your-installation)).
- **Connector keys:** enter each stored key again with **New key** (Settings → Connectors); a key in `.env` as `LG_TARGET_<ID>_KEY` needs nothing.
- **Bell "definitions set aside":** rename or remove the definition ([TROUBLESHOOTING.md](TROUBLESHOOTING.md#the-bell-says-n-definitions-set-aside)).
- **`PLATFORM_DIR=<the platform folder>`** in the pipeline's `.env` when the platform is not beside it as `../platform` ([CONFIGURATION.md](CONFIGURATION.md#the-database-pipeline-from-the-platform)).
- **Quarterly purge:** off until an administrator turns it on in Settings → Quarterly. When on, each quarter waits for
  the server: in the database folder, `./confirm_purge.sh` shows the quarter due and `./confirm_purge.sh <quarter>`
  (for example `./confirm_purge.sh 2026Q4`) confirms it once its report is VALID ([OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge)).
- **Pipeline database role (once),** when the pipeline's `.env` uses `MONGO_USER=lookingglass_pipeline` and the
  administrator account is in `/etc/looking-glass/mongo-admin.env` (database folder, installation's user):
  ```bash
  sudo cat /etc/looking-glass/mongo-admin.env | ./create_pipeline_db_user.py --update-rights
  ```
  The account loses MongoDB's `readWrite` (which can drop collections) for a role that cannot; its password stays.
  Another account: run `./create_pipeline_db_user.py` without `--update-rights`. Someone else's MongoDB: `--print` shows the commands.
- **Backup key:** `platform/manage/backup.sh` refuses without one ("NOT BACKED UP"): make a key pair on your own
  computer, copy the public half to `platform/backup_public_key` ([OPERATIONS.md, Backups](OPERATIONS.md#backups)), keep
  the private key off the server (no restore without it). `--unencrypted` holds `.env` and accounts in the clear.
- **MongoDB log rotation,** if Looking Glass installed MongoDB earlier (Looking Glass folder):
  ```bash
  sudo database/mongo_log_rotation.sh --now
  ```
  Daily or past 100 MB, 14 compressed logs; safe to repeat; no restart. A MongoDB that was yours rotates its own log.
- **Sectors** come from network types (Settings → **Network names & types**; Shadowserver's column is *Industry
  (Shadowserver)*). An installation that never set the types sees its sectors as Unknown: use **Identify networks**, and **Edit on the Definitions page**.
  **Make it again** (Settings → Quarterly) recounts an earlier quarterly report.
- **Report runs** that refused, failed or quarantined a report now show on the bell and Settings → Task monitor: read
  **What went wrong** and **To check** ([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)).
- **Quarantine:** mail neither validly signed by Shadowserver nor sent From it is quarantined whatever the blocking
  setting. Files are kept `QUARANTINE_KEEP_DAYS` days (10 by default; Settings → Workers → *Days the quarantine keeps
  files*), then purged; a held-back report older than that can no longer be released, so release what you want before
  updating. Domain (TLD) reports are listed in Settings → Workers → **Reports not loaded**: do not rename them.
- **Accounts and network:** **Admin → Users → Add a person** makes one-time sign-up links; `VIEWER_NETWORKS` accepts
  `internal`; if the bell warns the address no longer matches the self-signed certificate or `MONGO_BIND`, run
  `cd platform && deploy/make_tls_cert.sh <the name or address people use>`.
- **`/healthz` answers this computer only:** use `curl -sk https://localhost:<your port>/healthz` here or through the
  reverse proxy. A certificate named "Looking Glass" keeps that name until you run `deploy/make_tls_cert.sh <the name
  people use>` (screens then trust it once more).
- **Libraries:** run `deploy/update_libraries.sh` once (platform folder), then `deploy/reload.sh`.
- **Every update first checks** the MongoDB certificate rules (a rule that stops, stops the update before any change:
  [TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate)) and the top of the platform's and
  pipeline's folders (an entry it names: move it aside with the command given).
- **Report feed:** `ssh -V` must show OpenSSH 8.1 or later. Report-text numbers: [SECURITY.md](SECURITY.md#numbers-in-report-text).
- **Guided installer:** a value that cannot be written to `.env` as typed stops it at the start; an installation that
  already holds one keeps running, but change that password where it is set before you run the installer again.
- **Maintainers only:** `.maintainer_paths` (a plain file, not writable by group or others; one path and reason per line).

If `deploy/looking-glass.service.template` changed, run `python3 deploy/service_unit.py install` in the `platform` folder (it asks first).

## Checking a release's signature

Every release tag, and every commit on `main`, is signed with the maintainer's SSH key. GitHub lists it as **Looking Glass
commit signing**, with this fingerprint:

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

A good tag ends with `Good "git" signature ... with ED25519 key SHA256:OgsRca...`. Compare the fingerprint with the one
on this page before you trust it. On GitHub, signed commits and tags show **Verified**.

**Checking the installed files against the signed release.** In the `platform` folder, run
`python3 deploy/verify_install.py --fetch`, and add `--folder ../database` for the database pipeline. It fetches the
release's signed tag from GitHub, checks the signature against the key above, and compares every installed code file
with the release's list. It names each file that was changed, added or is missing. It is the only time this tool
connects anywhere. Without `--fetch` it compares with the list on this computer, which someone able to change the code
could change too.

## Uninstalling

Run `./uninstall.sh` from the top of the Looking Glass folder (the one with `install.sh`), as the user who installed
it. It shows what it will remove and what it keeps, and asks before it starts.

| Command | Removes | Keeps |
|---|---|---|
| `./uninstall.sh` | platform service, helper services, timers, update path unit, pipeline schedule, the installer's firewall rule for Caddy ("Looking Glass HTTPS"), the `shadowserver` command | reports database, MongoDB, this folder |
| `./uninstall.sh --remove-database` | also the reports database, accounts `lookingglass_pipeline` and `lookingglass_ro`, role `lookingglass_pipeline_on_<database>`, `/etc/looking-glass` | other databases, accounts, roles |
| `./uninstall.sh --remove-mongodb` | also MongoDB and **all** its data, only if Looking Glass installed it | a MongoDB that was there before Looking Glass (never touched) |
| `./uninstall.sh --remove-files` | also this folder | nothing |
| `./uninstall.sh --all` | everything above | system packages |

- `--dry-run` (with any option) changes nothing.
- With `whiptail` the questions come in windows: **Go ahead** or **Cancel** (the default), then a window to type each
  kind of data's word (**Keep it** keeps it). Without it, they are asked as text.
- Deleting data needs a typed confirmation, never a yes/no button: the database name, `remove-mongodb`, or the folder
  name; a word typed wrong keeps the data and stops before anything is changed. Unattended: `--yes --i-understand-data-loss`.
- It removes only what belongs to **this** folder; other installations, other cron jobs and a MongoDB it did not install are left alone.
- **Back up first:** `platform/manage/backup.sh` (needs `platform/backup_public_key`, refuses without:
  [OPERATIONS.md, Backups](OPERATIONS.md#backups)) and `mongodump` for the reports.
- Firewall rules you added for the platform's port (A7 / B6) stay: remove them yourself.
- Caddy and its firewall rule go only when the port after `reverse_proxy https://127.0.0.1:` in `/etc/caddy/Caddyfile`
  is `LG_PORT` in `platform/.env`. Otherwise (or when `LG_PORT` is missing) Caddy is left alone; to remove it:
  `sudo platform/deploy/caddy_front.sh remove`.
- `~/looking-glass/libraries` goes with `--remove-files` only inside this folder; elsewhere (read-only):
  `chmod -R u+w ~/looking-glass/libraries && rm -r ~/looking-glass/libraries`.
- After a plain `./uninstall.sh`, `./install.sh` installs again with the kept settings and data.

## Troubleshooting

Every known problem and its fix is on one page: [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
