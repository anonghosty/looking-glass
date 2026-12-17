# Reported and fixed

People who reported a problem in Looking Glass that led to a fix. Security reports are credited the same way, by the
name or handle the reporter chooses ([SECURITY.md](SECURITY.md)).

| Reporter | Reported | Fix |
|---|---|---|
| **Nathaniel Tuffour**, DoubleOSEC Limited ([LinkedIn](https://www.linkedin.com/in/nathaniel-tuffour-067749317/)) | Report files pulled through the Shadowserver API were downloaded but not loaded when their name joined the report type and the list name with `_` (as in Shadowserver's own example, `2022-08-31-scan_stun_example_com-asn.csv`). | A fix was made on 17 December 2026 (such a file loads under the report type the API lists for it) and is in the next release. |
