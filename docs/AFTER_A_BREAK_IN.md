# After a break-in

Somebody who takes over a server can also change what it remembers. A **second computer** keeps a copy of what happens in
Looking Glass, and the encrypted backups. **What arrived there before the break-in stays as it was.** What a server sends once
it is no longer yours can be false or incomplete. Optional: [set it up](OPERATIONS.md#a-second-computer) before you need it.

## The first hour

1. **Do not clean up and do not restart the server.** Both destroy traces.
2. **Cut it off from the network** (the cable or the virtual network card), but leave it on.
3. **Copy the evidence:** on the second computer, `/var/lib/lg-keep/`, to a disk that you then take off.
4. **Change the passwords that were on the server** (mailbox, report API, database, connectors), from a clean computer.
5. **Write down** what you saw and did, with the times.

**Start nothing from the Looking Glass folder with `sudo`:** the intruder may have changed it. Where root is
needed on the server, sign in afresh, not in a shell that was open there before, and use the system's own commands: `systemctl status looking-glass-evidence` (is the sender running) and
`sudo journalctl -u looking-glass-evidence` (what it said). Take `lg_keep.py` for the clean computer from the release's page.

## The questions

| Question | Where to look |
|---|---|
| How did they get in? | `sudo lg-keep show --web --from "2027-01-15 08:00"`: entries and web requests in the order of time. One address: `--ip`; one account: `--account CODE` |
| Since when? | The first entry that is not yours, the first alarm mail, and in `show` a line that the program files changed when nobody updated |
| What was changed in the log? | `sudo lg-keep check FOLDER`, with a copy of the server's `data/audit.log` and `data/audit_archive/`: names each entry removed or changed |
| What did they do? | On a clean computer: `python3 -B lg_keep.py open EVENTS KEY`, with a copy of `/var/lib/lg-keep/events` and your private backup key: the whole entries, with names and targets |
| Was data taken? | The downloads and copies in those entries. When the server or the database itself was reached: assume everything was |
| Was it a hole in a supplier's part? | The release's library list and notes, and Security → Code check |
| Did they leave a way back in? | Accounts, roles, passkeys, sessions, sign-up links and connectors; on the server its accounts, SSH keys and timers. The safe way is a new server, from a backup older than the first trace |
| Is it encrypted, with a demand for money? | Restore from the second computer's backups ([how](OPERATIONS.md#backups)). Tell the police and your national CSIRT |

What you cannot answer is "unknown": write that down too. A duty to report has a deadline in your own law (in the EU
72 hours for personal data).

## What is sent

| | Readable there | Only with your private backup key |
|---|---|---|
| Audit entries | time, event, address, a code for the account, the hashes that join them | the whole entry |
| Web requests (with Caddy in front) | time, address, method, page without what followed "?", answer | |
| Every five minutes | that the server is there, its last entry, its release and code | |
| Backups | their size and day | the platform's and the report database's; the pipeline's is not sent |

The second computer keeps entries and requests for 400 days, and of the backups all of 7 days, the first of each week for
4 weeks and of each month for 12 months. The newest one and the 12 newest months stay however old they are.
It mails you when the server goes silent, when no new entry came for 48 hours, when the log no longer fits the copy, when
no backup came for 26 hours or one is much smaller, and when its disk fills. Every Monday it says when the newest entry came
and how many in the last two weeks: **compare that with what your team did. No mail on Monday: look at it.** On Looking
Glass the administrators' bell warns when the second computer does not answer for 30 minutes.
