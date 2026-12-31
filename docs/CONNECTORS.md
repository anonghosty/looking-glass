# Connecting OpenCTI and MISP

Looking Glass can send its own analysis of your Shadowserver reports to your CSIRT's OpenCTI or MISP, on their own
servers, over HTTPS. Nothing comes back in.

## What is sent, and what never is

**Sent**, per report day and device: the Shadowserver reports the device is in, their records and relation to it,
days seen and first reported, each report's impact in plain words, infections with Looking Glass's description and
recommended action, the CVEs Shadowserver reported, suggested ATT&CK techniques with the reason (marked suggested
until a researcher confirms them), and a decoded check-in's family and format only.

**Never sent:** Shadowserver's raw rows (OpenCTI and MISP have their own connectors for those), findings, notes,
people's names, time to act, combination codes.

The devices are victims, never indicators to block: in MISP `to_ids` is off, and in OpenCTI the address has no score.

## Before you start

- **Outbound HTTPS** from the Looking Glass server to the platform, in every `ACCESS_MODE`, `local` included.
- **A trusted certificate.** A public certificate works as it is. For your organisation's own certificate authority,
  put its certificate (PEM) in `CONNECTOR_CA_FILE` in `.env`; it needs the *key usage* extension, which newer Python
  versions require.
- **A name or an address** (an IP address if the certificate names it). Loopback, link-local and cloud metadata
  addresses are always refused. There is no proxy.
- **`CONNECTOR_KEY_SECRET`** in `.env` (set by the installer; else `openssl rand -hex 32`, then `deploy/reload.sh`)
  encrypts the keys you enter.
- **The sender**, its own service every 15 minutes, never inside the web service (Settings → Connectors says when it
  is not installed):

  ```bash
  deploy/connectors_timer.sh install    # once (sudo)
  deploy/connectors_timer.sh status     # whether it runs, and when next
  deploy/connectors_timer.sh run        # send now (through its service; asks for sudo)
  ```

## Setting up OpenCTI

For OpenCTI 7, done once by its administrator.

1. **MITRE ATT&CK data.** Run OpenCTI's MITRE ATT&CK connector first: Looking Glass links to those entries and sends
   no copy of a technique.
2. **A role** (Settings → Security → Roles), for example "Looking Glass connector", with only: access knowledge and
   create / update knowledge (`KNOWLEDGE`, `KNOWLEDGE_KNUPDATE`), the TAXII feeds (`TAXIIAPI`), and the API with a
   token (`APIACCESS`, `APIACCESS_USETOKEN`). No *Manage labels* and no settings right.
3. **A group** (Settings → Security → Groups) with that role, maximum confidence **50**, and the markings TLP:CLEAR,
   TLP:GREEN, TLP:AMBER (TLP:AMBER+STRICT or TLP:RED only if you will send with them) plus the **MITRE ATT&CK statement
   marking**, so the connector can link to MITRE's entries.
4. **A user** in that group only. OpenCTI also puts new users in its default group: remove it, or set the user's
   maximum confidence to 50, or objects arrive at 100.
5. **Three labels** (Settings → Taxonomies → Labels): `looking-glass`, `victim-device`, `looking-glass-analysis`.
   Without them the labels are left off; nothing else changes.
6. **An API token** for that user, copied when OpenCTI shows it (only once).
7. **A TAXII Push ingester** (Data → Ingestion → TAXII Push) owned by that user, **started** (a new one is stopped,
   and its address then answers "not found"). Its address for Looking Glass:
   `https://<your OpenCTI>/taxii2/root/collections/<its id>/objects/`.

What arrives, per report day: one **grouping** per device (its address, how many reports, the day), with the target's
TLP and signed by your organisation; one **note** per device and report, listing the report (linked to Shadowserver's
page), records, days seen, impact, infections, CVEs, the ATT&CK suggestion with its reason and the recommended
action; and the **address**, described as a victim, linked to its malware, CVEs and techniques.

The pictures below, and those of MISP, come from test systems, with example addresses and private AS numbers.

![OpenCTI: one grouping per device and report day, marked TLP:AMBER and signed by the CSIRT](media/connectors/opencti-groupings.png)

![OpenCTI: a Looking Glass note, one fact per line](media/connectors/opencti-note.png)

![OpenCTI: the device's address, a victim, linked to its malware and ATT&CK techniques](media/connectors/opencti-device.png)

![OpenCTI: the suggestion links to MITRE's own technique; Looking Glass sends no copy](media/connectors/opencti-attack-technique.png)

## Setting up MISP

For MISP 2.5, done once by its administrator.

1. **A role** (Administration → Add role), for example "Looking Glass connector", with only **Add**, **Tagger** and
   **Tag Editor** (the built-in roles that create tags have more rights). A key of a site or organisation
   administrator, or of a user who can sync, is refused.
2. **A user** in your organisation with that role, and an **auth key** for it (used for MISP's API only, never to
   sign in to its pages).
3. **The tlp taxonomy** enabled (Event Actions → Taxonomies).
4. **Galaxies updated** (Galaxies → Update galaxies), so the ATT&CK suggestions show as MISP's ATT&CK galaxy.

What arrives: one **event** per report day ("Looking Glass analysis 2026-11-23: 7 device(s)"), shared with your
organisation only and never published by Looking Glass. It holds one ip-port object per device (tagged with the
reports, relation, impact, infections and CVEs), the ATT&CK suggestions as galaxy entries, and an **event report**: a
summary of every device, then per device a table of its reports and the details.

![MISP: the day's event, shared with your organisation only and not published](media/connectors/misp-event.png)

![MISP: a device object, its address not an indicator, with Looking Glass's tags](media/connectors/misp-device-object.png)

![MISP: the event report's summary, one entry per device](media/connectors/misp-event-report-summary.png)

![MISP: the event report per device: its reports in a table, the details as a list](media/connectors/misp-event-report-device.png)

## Adding the target in Looking Glass

Administrators, in Settings → Connectors → **Add a target**:

1. Choose OpenCTI or MISP, give the address and the key, and pick the TLP (AMBER by default).
2. **Test.** Looking Glass checks the address, the certificate, the key and its rights, then sends one test object
   ("Looking Glass connector test"). Only a target that passes is saved.
3. It is saved **off**. Tick what it receives: constituency networks (whole, or some address blocks) and other
   ranges (nothing is sent until you do).
4. **Turn it on.** It is checked again; if it was changed or deleted meanwhile, nothing is turned on. The next run
   sends the last 30 days, then each new day once its reports have arrived.

Adding, changing or removing a target, or a new key, needs your passkey or authenticator code every time. Every
send, failure and revocation is audited.

## How the data stays up to date

Each **report day** is its own unit:

| | MISP | OpenCTI |
|---|---|---|
| A new day | a new event for that day | new groupings and notes for that day |
| The same day, changed | the same event updated | the same objects updated |
| Something no longer true for that day | its tags removed | revoked |
| A day the quarterly purge removed, by its own record | its event deleted | revoked |

**A new day never overwrites an earlier one.** A device seen on the 23rd and 24th is in both days; the 23rd's note
keeps saying "seen on 8 days", the 24th's says 9: history, not a duplicate.

**Within a day nothing is doubled:** every object has a fixed id, so sending a day again updates it. A day is worked
out again when late records arrive, when Looking Glass's knowledge changes (an ATT&CK suggestion confirmed, a
recommended action reworded), or when the target's TLP or selection changes; only changed objects are sent.

**What days share exists once in OpenCTI** (the address, the malware, the CVEs, MITRE's techniques); each day adds
its links.

**OpenCTI imports after accepting a send**, so ten minutes later Looking Glass resends any object it does not hold,
up to three times. One still missing is reported in the connector's log and the audit log; OpenCTI's reason is under
Data → Ingestion, in the work's errors.

The Audit portal's **Data sent out** tab shows the auditor every target and everything sent, retried, revoked or
refused.

## When a target pauses

The checks run again before each run, without a test object. A target that fails them, or failed three runs in a
row, is **paused**: nothing is sent, Settings → Connectors says why, and the administrators' bell rings
(*Connector paused: Lab MISP (MISP)*, with the reason). Fix the cause on the platform, then turn the target on again.
Each message and its fix: [TROUBLESHOOTING.md, Connectors](TROUBLESHOOTING.md#connectors).

## Keys

A key is entered once, tested and stored encrypted in `data/connector_keys.enc`, never shown again, sent to a page or
logged. A key in `.env` as `LG_TARGET_<ID>_KEY` (exact name on the target's card; then `deploy/reload.sh`) is used
instead. **New key** on the target tests a replacement before keeping it. A stored key works only for its address:
after an address change the card asks for it again ("This target has no usable key: enter it again").
