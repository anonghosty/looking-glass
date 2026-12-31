# How the audit log proves itself

For auditors: how the audit log is made tamper evident, how to check it without trusting Looking Glass, and what to
check besides the proof. The Audit portal: [user
guide](USER_GUIDE.md#the-audit-portal-audit); the protections behind it: [SECURITY.md](SECURITY.md).

In short: every entry carries the fingerprint of the one before, so the fingerprint of the newest entry (the **head**)
stands for the whole log. The auditor keeps the head outside the server; if at the next audit that head is still at the
same entry number, nothing before it was changed.

## 1. Each entry carries the hash of the one before it

`data/audit.log` holds one JSON entry per line. Each has a field `prev`: the SHA-256 of the previous line exactly as
written (its UTF-8 bytes, without the newline).

```text
entry 1  {"t": …, "event": "login", …,        "prev": "000…000"}
entry 2  {"t": …, "event": "login_failed", …, "prev": SHA-256(line 1)}
entry 3  {"t": …, "event": "user_role", …,    "prev": SHA-256(line 2)}
```

Change one character and SHA-256 changes completely, and no one can find two inputs with the same SHA-256, so **the
hash of line 3 depends on lines 1, 2 and 3 together**. The first chained entry's `prev` is 64 zeros (or, after
retention removed the oldest archives, the last hash of the newest removed one; section 7).

## 2. The head

The **head** is the SHA-256 of the newest line with its entry number, written `hash@entry`, for example
`9f2c…a41e@1200`: it stands for **every entry from 1 to 1,200, exactly as written**. It is kept in `data/audit.head`
and shown in the Audit portal (Integrity and evidence), after every proof-package download and in the evidence report.

## 3. Checking the chain

The check compares each line's `prev` with the SHA-256 of the line before it.

| What was done to the log | What the check finds |
|---|---|
| An entry was changed, inserted or removed | the `prev` links no longer line up: broken at that point |
| Entries were cut from the end, or `audit.head` deleted | not verified. The next entry records it; from then on the log is *whole now, with a past event*, said for good; the last entries before it may be missing or changed: compare with your earlier head or a checkpoint, and ask the operator what happened |
| A line was cut off while it was written | *damaged*, not verified, for good: the same advice. The portal lists it, and an administrator can have it recorded as known by this server: the verdict stays. An older version may have counted it twice: a warning says so, and the next start corrects it (`audit_count_corrected`) |
| `audit.seal` deleted or rewritten, then a pre-chain entry changed | a break: the seal's count and SHA-256 are taken from its own entry in the chain (`audit_sealed`) |
| An archive deleted, with hand-written, made-up or no retention notes | a break: every rotation entry still in the log must point to an archive that is there (same name, same last link) or to a note for exactly that archive, backed by its removal entry in the chain; a note is matched by last link as well as name, so the archive's real name and dates are judged; a note for an empty archive, or a line that is not a note, is a break |
| An archive noted as removed is still there | whole: said by name, not a break, its entries counted once (a stop before it went); not whole, or noted before the newest: a break |

A stop of Looking Glass loses no entry already written. Sign-ins, changes to accounts, roles and settings, and exports
are on the disk before they are answered. A power cut can take about the last second of the others: compare with your
earlier head or a checkpoint.

The portal's **Verify the audit log** runs the same code as the verifier in the proof package (`audit_verifier.py`),
so the two never disagree. That is still Looking Glass checking itself, hence the next step.

## 4. Checking it without Looking Glass: the proof package

The **proof package (ZIP)** (Audit portal → Integrity and evidence → Proof to take away) holds:

| File | What it is |
|---|---|
| `log/` | the log's files as stored (`audit.log`, `audit_archive/*.log.gz`, the retention notes `removed.jsonl`, `audit.head`, `audit.seal`), copied at one moment under the writers' lock |
| `audit_log.csv` | every entry, numbered as in the chain (the last row is the head), formula-safe, listed in `MANIFEST.json`: a readable copy for working papers; the proof is `log/` |
| `MANIFEST.json` | the SHA-256 of every file in the package, and its head |
| `verify_audit_log.py` | the verifier: Python 3.8 or newer, standard library only, short enough to read |
| `README.txt` | what to keep, and how to check at the next audit |

On the auditor's own computer, with no network and no Looking Glass:

```bash
python verify_audit_log.py
```

It checks every link, the seal, the head and `MANIFEST.json`, and ends with `RESULT: verified` (exit code 0),
`verified, with 1 past event` (3) or `NOT verified` (1), saying where.

After the download the page shows the ZIP's SHA-256 and its head (`hash@entry`): keep both in the working papers.
Looking Glass also writes both into the audit log, so every later package carries this one's receipt.

### Check the verifier itself

A tampered server could hand out a verifier that always says "verified". So:

- **Compare its SHA-256** (`sha256sum verify_audit_log.py`, or `Get-FileHash verify_audit_log.py` in Windows
  PowerShell) with the current release's, published here outside the server:

  ```text
  04bd7360d7b4cc5cb38499c6f4dd2d6ee1d391e203947f1d112f786f2a4bd9f5
  ```

  An older release ships its own verifier: compare with this guide in the repository's history at that release. The
  evidence report and `README.txt` print the SHA-256 of the verifier the server handed out.
- **Or use the copy from GitHub:** `platform/audit_verifier.py` in
  [the repository](https://github.com/anonghosty/looking-glass), saved as `verify_audit_log.py` next to `log/`.
- **Or read it:** this guide describes everything it checks.

## 5. What a whole chain cannot prove on its own

A whole chain proves that its entries fit together as they stand. Whether it is still the log you saw last time, or one
written anew by someone who controls the server, it cannot tell on its own: only a head or checkpoint kept outside the
server can, for the entries up to it (section 6).

## 6. The earlier head: what defeats a rewrite

At the end of an audit, the auditor writes down the head, for example `9f2c…a41e@1200`, and keeps it **outside the
server** with the working papers. At the next audit, with a new proof package:

```bash
python verify_audit_log.py --earlier 9f2c…a41e@1200
```

or the portal's **Compare with an earlier audit**. The check looks at entry 1,200 of today's log:

| Result | What it means |
|---|---|
| **Found at entry 1,200** | entries 1 to 1,200 are exactly what they were at the earlier audit; faking this would need different content with the same SHA-256, which is not feasible |
| **Not found** | the log was rewritten since, even if the chain is whole today (section 5), or the head was noted wrongly |
| **Found, but at another entry number** | entries before it were added or removed |
| **Found, but the chain is broken** | the entries up to the earlier head are as they were; something after it was changed (the check says where) |

The hash proves what the entries say, the number that none were added or dropped before it. The proof holds only if the
earlier head is kept where the server's operator cannot change it.

### Between audits: signed checkpoints

Every day Looking Glass writes a **checkpoint** (`data/audit_checkpoints/checkpoint-<time>.json`): the head's hash and
entry number, signed with the installation's own key (an SSH signature, `.sig` beside it), and recorded in the log. The
key is made on first use and its **public key is written into the log** ("Signing key for checkpoints and backups
made"). The verifier checks each checkpoint like an earlier head:

```bash
python verify_audit_log.py --checkpoints FOLDER_OF_YOUR_COPIES --key signing_key.pub
```

| Result | What it means |
|---|---|
| **found at their entry** | the log up to each checkpoint is as it was when the checkpoint was made |
| **entry N is not the one it recorded** | the log up to it was changed or rewritten since |
| **beyond the end of the log** | entries were cut from the end |
| **signature INVALID** | the checkpoint was altered, or signed by another key: without `--key`, one the log does not record; with `--key`, any key but the one you gave |

Give `--key`, so that **only** the key you noted is trusted; without it, the keys the log records are used (the report
says which). Copy the checkpoints to another computer: **only a copy elsewhere** still proves the log when someone
controls the server, where the key and the first copy are. Use `AUDIT_CHECKPOINT_COPY_DIR` (a share on another computer
the server can write but not delete from), or another computer fetching `data/audit_checkpoints/`
([OPERATIONS.md](OPERATIONS.md#audit-checkpoints)). Note the key's fingerprint (**Integrity and evidence**).

## 7. Retention and the entries before the chain

**Retention.** At `AUDIT_ROTATE_MB`, `data/audit.log` is compressed into `data/audit_archive/` and the chain goes on in
a new file. Archives older than `AUDIT_RETENTION_DAYS` (default 400) are deleted; each one's last hash and entry count
go first to `removed.jsonl`, so the chain still checks out and entry numbers still count from the start. Each removal
is also **an entry in the chain** ("Old audit archive removed by the retention", with its entries, newest time and last
link), so it cannot be hidden or its note changed; one made between two writes is recorded with the next entry. A removed
archive that somebody puts back is not deleted again: it stays, with the names and addresses in it, and the check names it
until you move it out.

A removal must also be **allowed**: only once the archive's newest entry is older than the retention. Neither value is
taken from the note: the removal time is that of its chain entry, and the retention is the **setting in force then, as
recorded in the chain** ("Audit log retention setting recorded": at start-up, on every change, and right before a
removal). A note claiming a later time or a shorter retention is forged. A removal not allowed makes the log not whole
and is recorded as an **alert** ("Audit archive deleted BEFORE its retention ended"). Every change of the setting is
visible and listed in the evidence report; removals from before it was recorded are marked "setting not recorded".

The archive's dates are not taken from the note either: **each rotation is in the chain** ("Audit log archived": name,
number of entries, oldest and newest times, last link) as the first entry of the new file, so a note that disagrees
makes the log not whole. For archives made before rotations were recorded the note is all there is. A removed archive
followed by a long time without any entry is reported (`AUDIT_GAP_DAYS`; `--gap-days` in the verifier). The evidence
report lists every removed archive. An earlier head inside one can no longer be compared; the check says so. Set the
retention to cover the time between audits ([CONFIGURATION.md](CONFIGURATION.md#audit-portal-and-the-audit-log)).

**Entries before the chain** (written by older versions, without `prev`) are kept, counted as "written before the
chain started", and **sealed** once: their number, time span and SHA-256 go to `data/audit.seal`, and the seal is an
entry in the chain. Later changes are detected; nothing can prove they were unchanged before the seal: the first
chained entry after them says so, as a past event.

## 8. What to check besides the proof

- **The oldest entries, before your first head** (or first signed checkpoint kept outside the server): the proof does
  not cover changes made before it. Take a head at the first audit; it proves every entry up to it from then on.
- **Completeness when written:** an action the application never logged cannot be shown by any hash. The control
  checks (LG-08, LG-15) and the auditor's own testing address what is logged.
- **What lies outside the application:** the server's operating system, its clock (LG-12 reports the NTP status) and
  network. Backups are signed and logged, but where they are kept and whether they restore is the operator's part
  ([OPERATIONS.md](OPERATIONS.md#backups)).

## 9. An auditor's routine

1. **This audit.** Verify the log, download the **evidence report (PDF)** and the **proof package (ZIP)**, and run
   `python verify_audit_log.py` on your own computer. Keep the ZIP's SHA-256 and the head (`hash@entry`) with your
   working papers.
2. **Next audit.** Download a new proof package and run `python verify_audit_log.py --earlier HASH@ENTRY` with the head
   you kept (or **Compare with an earlier audit**); keep the new head. With checkpoint copies kept away from the
   server, also run `--checkpoints` on them with `--key` and the public key you noted.
3. **Every comparison and download is itself audited.**
