# Connecting the mailbox that receives your Shadowserver reports

The pipeline only reads the mailbox receiving your reports: nothing is marked read, moved or deleted. The installer
(`../install.sh`) asks for the values below, tests them with a real login and writes them to `.env`.

| Your mail system | Use | What you need | Admin rights? |
|---|---|---|---|
| Gmail or Google Workspace | **A. App password** (simplest) | the address and an app password | no |
| Google Workspace | **B. Gmail API with a service account** (no password stored) | a JSON key file and the mailbox address | yes, Workspace super admin |
| Microsoft 365 / Exchange Online | **C. Microsoft Graph** | tenant ID, client ID, client secret, mailbox | yes, Entra admin |
| Any other mail server (cPanel, Zimbra, Roundcube, Dovecot...) | **D. IMAP** | server, login, password | no |

**No reports yet?** Sign up your CSIRT for Shadowserver's free daily reports:
https://www.shadowserver.org/what-we-do/network-reporting/ (national CSIRTs:
https://www.shadowserver.org/partner-with-us/). A dedicated mailbox (for example `shadowserver@your-csirt.org`) keeps
them apart from people's mail.

**Give Looking Glass a folder (or Gmail label) only for the reports.** The pipeline reads every message in it, so fill
it with a mail rule (sender ending in `@shadowserver.org`). Deliver them **unmodified**: a gateway that adds a banner,
rewrites links or re-encodes attachments breaks Shadowserver's signature, and the sender check says so (Settings →
Workers, *Sender check, last 7 days*).

---

## A. Gmail or Google Workspace with an app password

1. Turn on **2-Step Verification**: https://myaccount.google.com/signinoptions/two-step-verification
2. Create an **app password** ("Looking Glass"): https://myaccount.google.com/apppasswords
   Google shows its 16 letters once (spaces don't matter).
3. Google Workspace only: an administrator may need to allow IMAP
   (Admin console → Apps → Google Workspace → Gmail → End user access → POP and IMAP access:
   https://admin.google.com/ac/apps/gmail/enduseraccess) and app passwords / 2-Step Verification.

Settings (`.env`):
```
MAIL_PROVIDER=imap
IMAP_SERVER=imap.gmail.com
IMAP_USER=you@gmail.com
IMAP_PASSWORD=<the 16-letter app password>
IMAP_FOLDER=INBOX
IMAP_VERIFY_TLS=true
```
`IMAP_USER` may be you@your-domain, `IMAP_FOLDER` a label. In this file a `#` behind a value is part of the value: put
a comment on its own line.
Folder and label names are used exactly as written, spaces included, no quotes (`IMAP_FOLDER=Shadow Reports`); a
nested label takes a slash, e.g. `CSIRT/Shadowserver`.

## B. Google Workspace with the Gmail API (service account)

No mailbox password is stored; the service account may only read mail (scope `gmail.readonly`).

1. **Project:** create or reuse one: https://console.cloud.google.com/projectcreate
2. **Gmail API:** enable it there: https://console.cloud.google.com/apis/library/gmail.googleapis.com
3. **Service account:** https://console.cloud.google.com/iam-admin/serviceaccounts → *Create service account*
   ("looking-glass", no roles) → open it → *Keys* → *Add key* → *JSON*. The downloaded file is the credential: keep it
   safe. (If key creation is blocked, the policy `iam.disableServiceAccountKeyCreation` must allow it for this
   project.) Note its **Client ID** (a long number, *Details* tab).
4. **Domain-wide delegation** (Workspace super admin): https://admin.google.com/ac/owl/domainwidedelegation →
   *Add new* → the Client ID → OAuth scope `https://www.googleapis.com/auth/gmail.readonly` → *Authorize*. It can take
   a few minutes.
5. Copy the JSON key to `database/secrets/` on the server, mode 600 (the installer does this).

Settings:
```
MAIL_PROVIDER=gmail_api
GMAIL_SERVICE_ACCOUNT_FILE=secrets/gmail-service-account.json
# the mailbox that receives the reports
GMAIL_USER=shadowserver@your-domain
# or the label your reports get, e.g. Shadowserver
GMAIL_LABEL=INBOX
```

## C. Microsoft 365 / Exchange Online with Microsoft Graph

Exchange Online no longer accepts IMAP passwords (basic authentication), so Microsoft 365 mailboxes are read through
Microsoft Graph with an app registration.

1. **Register an app:** Microsoft Entra admin center → *App registrations* → *New registration*:
   https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade
   Name "Looking Glass", *Accounts in this organizational directory only*, no redirect URI → *Register*.
   Note the **Application (client) ID** and **Directory (tenant) ID** on its *Overview*.
2. **Permission:** *API permissions* → *Add a permission* → *Microsoft Graph* → *Application permissions* →
   **Mail.Read** → *Add permissions* → **Grant admin consent for <your organisation>**.
3. **Secret:** *Certificates & secrets* → *New client secret* (for example 24 months) → copy its **Value** (not the
   Secret ID), shown only once. Note in your calendar when to renew it.
4. **Limit the app to the one mailbox (strongly recommended).** Until restricted, Mail.Read can read every mailbox in
   the organisation. In Exchange Online PowerShell
   (https://learn.microsoft.com/powershell/exchange/connect-to-exchange-online-powershell):
   ```powershell
   New-ApplicationAccessPolicy -AppId <client ID> -PolicyScopeGroupId shadowserver@your-domain -AccessRight RestrictAccess -Description "Looking Glass reads only the Shadowserver mailbox"
   Test-ApplicationAccessPolicy -Identity shadowserver@your-domain -AppId <client ID>
   ```
   Microsoft's guide (and its newer *RBAC for Applications*): https://learn.microsoft.com/graph/auth-limit-mailbox-access

Settings:
```
MAIL_PROVIDER=microsoft_graph
MS_TENANT_ID=<Directory (tenant) ID>
MS_CLIENT_ID=<Application (client) ID>
MS_CLIENT_SECRET=<secret Value>
MS_MAILBOX=shadowserver@your-domain
# or the name of a folder, e.g. Shadowserver
MS_FOLDER=inbox
```
Personal outlook.com / hotmail.com addresses cannot be used; use a Microsoft 365 work mailbox.

## D. Any other mail server (IMAP)

Your mail administrator (or your webmail's settings) gives the **IMAP server name** (port 993, SSL/TLS). Use the
mailbox's login and password, or an app password if offered.

Settings:
```
MAIL_PROVIDER=imap
IMAP_SERVER=mail.your-domain
IMAP_USER=shadowserver@your-domain
IMAP_PASSWORD=<password>
IMAP_FOLDER=inbox
IMAP_VERIFY_TLS=true
# only for a server with its own certificate or authority: that file (PEM)
IMAP_TLS_CA_FILE=
```
For such a server, get the server's own certificate (this always works; an authority's only with the usual
extensions) from whoever runs it, compare its SHA-256 fingerprint with them
(`openssl x509 -in mail.pem -noout -fingerprint -sha256`) and put it into the pipeline's `secrets/`
folder: `IMAP_TLS_CA_FILE=secrets/mail.pem`. That file alone is then trusted, the server's name and the dates still
checked. Keep `IMAP_VERIFY_TLS=true`: without the check, someone on the network path could read the mailbox password and
hand over forged reports.

---

## Checking it

```bash
.venv/bin/python shadowserver_pipeline.py --test-mail     # logs in and counts the last day's messages
shadowserver check                                       # the whole setup, including the mailbox
```
What each answer means and what to do: [TROUBLESHOOTING.md, The mailbox check](TROUBLESHOOTING.md#the-mailbox-check).

## How often it runs

`shadowserver schedule every 30m` (the installer's default) runs the pipeline every 30 minutes, each run fetching only
e-mails and links not handled yet (`.mail_state.sqlite`). `shadowserver run --all` handles every e-mail of the period
again.
