# security-txt-check

Lint your `security.txt` against RFC 9116 before you publish it: required fields, stale Expires, Canonical, URI rules and signed framing.

[![Checks](https://github.com/bde-labs/security-txt-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/security-txt-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/security-txt-check security-txt-check --now 2026-12-01T00:00:00Z security.txt

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/security-txt-check
security-txt-check --now 2026-12-01T00:00:00Z security.txt

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/security-txt-check.git && cd security-txt-check
python3 -B -m security_txt_check --now 2026-12-01T00:00:00Z samples/valid/unsigned.txt
python3 -B -m security_txt_check --now 2026-12-01T00:00:00Z samples/fail/stale.txt
bash check
```

Output of `python3 -B -m security_txt_check --now 2026-12-01T00:00:00Z samples/fail/stale.txt` (exit code 1):

```text
samples/fail/stale.txt:2 expires error: Expires 2021-12-31T18:37:07z is before --now (stale, RFC 3339 section 5.3)
samples/fail/stale.txt:2 expires info: lower-case t or z is valid in RFC 3339 section 5.6; reported erratum 7264 asks for upper-case and is not verified
files: 1, errors: 1, warnings: 0, info: 1
```

An offline linter for local `security.txt` files (RFC 9116). It reads files you already have and checks them. It never fetches a website, never scans anything and never verifies a signature.

This is a format linter, not a security audit. It is a demo on synthetic files (example.com and the RFC's own example values). Nothing here is permission to test any site (RFC 9116 section 5.5).

## Run

```
python3 -B -m security_txt_check [--json] --now YYYY-MM-DDTHH:MM:SSZ [--url URL] FILE...
bash check
```

- `--now` is required. The tool never reads the clock, so results are repeatable.
- `--url` is the retrieval URL you declare for the file. It is used only for the Canonical check.
- Output is one line per finding: `<file>:<line> <check-id> <severity>: <message>`, then a totals line. Line 0 means the whole file. `--json` prints one JSON object instead.
- Exit 0: no `error`. Exit 1: at least one `error`. Exit 2: bad usage, a missing or malformed `--now`, an unreadable file, a file that is not valid UTF-8 or a file larger than 65,536 bytes (one `error:` line on stderr, nothing on stdout).

## Checks

- `fields`: every line is blank, a comment or `Name: value` with one space after the colon. At least one `Contact`, exactly one `Expires`, and no repeat of a field the registry allows once (`Preferred-Languages`, `Bug-Bounty`). Unregistered names are `info` (researchers must ignore them). Field order is free; the literal ABNF order is only an `info`.
- `values`: URI fields need a scheme, web links must be `https://`, `Encryption` must point to a key and never hold one, `CSAF` should end in `provider-metadata.json`, `Bug-Bounty` is True or False, `Preferred-Languages` tags have a simplified RFC 5646 shape.
- `expires`: RFC 3339 date-time, stale before `--now` is an `error`, more than 365 days ahead is a `warning`.
- `canonical`: with `--url`, the URL should be listed in Canonical and look like a security.txt location.
- `signed`: the OpenPGP cleartext framing (header, Hash line, blank line, signature armor lines). A signed file without Canonical gets an `info`.
- `lines`: mixed CRLF and LF line endings are a `warning`.

## Limits and notes

- The registry snapshot in `security_txt_check/registry.json` is dated 2026-03-07 (10 fields, including CSAF and Bug-Bounty). Later registry changes are not known to the tool.
- Reported errata 7264 (lower-case z) and 7743 (CRLF versus LF) are shown as notes, not rules; neither is verified.
- Signatures are not verified and keys are not handled. Language tags use a simplified shape, not full RFC 5646.
- The RFC 3339 parser accepts lower-case t and z and a space separator and reports them; leap seconds are read as the last second of the minute.
- Not covered: fetching, redirects, TLS, Content-Type, linked pages, percent-encoding rules beyond scheme detection.

## Contributing

Bug reports, new made-up samples and rule fixes are welcome. Open an issue at https://github.com/bde-labs/security-txt-check/issues or start a thread at https://github.com/bde-labs/security-txt-check/discussions. Run `bash check` before you send a pull request.
