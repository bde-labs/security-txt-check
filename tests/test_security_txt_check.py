import contextlib
import io
import json
import os
import unittest
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from security_txt_check import cli
from security_txt_check.checks import audit_text
from security_txt_check.model import Finding
from security_txt_check.registry import load_registry
from security_txt_check.stamp import parse_now, parse_rfc3339

HERE = os.path.dirname(os.path.abspath(__file__))
NL = chr(10)
CR = chr(13)
NOW_TEXT = "2026-12-01T00:00:00Z"
NOW = datetime(2026, 12, 1, 0, 0, 0)
FUTURE = "2027-06-30T00:00:00Z"
SIGNATURE = "c3ludGhldGljLXNpZ25hdHVyZS1ub3QtcmVhbA=="


def lines(*items: str) -> str:
    return NL.join(items) + NL


RFC_2_6 = lines(
    "# Our security address",
    "Contact: https://example.com/security",
    "",
    "# Our OpenPGP key",
    "Encryption: https://example.com/pgp-key.txt",
    "",
    "# Our security policy",
    "Policy: https://example.com/security-policy.html",
    "",
    "# Our security acknowledgments page",
    "Acknowledgments: https://example.com/hall-of-fame.html",
    "",
    "Expires: " + FUTURE,
)

RFC_2_7 = lines(
    "-----BEGIN PGP SIGNED MESSAGE-----",
    "Hash: SHA256",
    "",
    "# Canonical URI",
    "Canonical: https://example.com/.well-known/security.txt",
    "",
    "# Our security address",
    "Contact: https://example.com/security",
    "",
    "# Our OpenPGP key",
    "Encryption: https://example.com/pgp-key.txt",
    "",
    "# Our security policy",
    "Policy: https://example.com/security-policy.html",
    "",
    "# Our security acknowledgments page",
    "Acknowledgments: https://example.com/hall-of-fame.html",
    "",
    "Expires: 2021-12-31T18:37:07z",
    "-----BEGIN PGP SIGNATURE-----",
    "Version: GnuPG v2.2",
    "",
    SIGNATURE,
    "-----END PGP SIGNATURE-----",
)


def audit(text: str, url: Optional[str] = None) -> List[Tuple[str, str]]:
    return [(f.check, f.severity) for f in audit_text(text, NOW, url)]


def findings(text: str, url: Optional[str] = None) -> List[Finding]:
    return audit_text(text, NOW, url)


def body(*extra: str) -> str:
    return lines("Contact: https://example.com/security", "Expires: " + FUTURE, *extra)


def run(args: List[str], files: Dict[str, bytes]) -> Tuple[int, str, str]:
    def reader(path: str) -> bytes:
        if path in files:
            return files[path]
        raise OSError("missing")

    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args, reader)
    return code, out.getvalue(), err.getvalue()


def sample(*parts: str) -> str:
    return os.path.join(HERE, "..", "samples", *parts)


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def sample_paths(folder: str) -> List[str]:
    root = sample(folder)
    return [os.path.join(root, n) for n in sorted(os.listdir(root))]


class FieldTests(unittest.TestCase):
    def test_rfc_2_6_example_with_new_expires_is_clean(self) -> None:
        self.assertEqual(audit(RFC_2_6), [])
        self.assertEqual(run(["--now", NOW_TEXT, "a.txt"], {"a.txt": RFC_2_6.encode("utf-8")})[0], 0)

    def test_missing_contact_is_error(self) -> None:
        self.assertEqual(audit(lines("Expires: " + FUTURE)), [("fields", "error")])

    def test_missing_expires_is_error(self) -> None:
        self.assertEqual(audit(lines("Contact: https://example.com/security")), [("fields", "error")])

    def test_two_expires_is_error(self) -> None:
        self.assertEqual(audit(body("Expires: " + FUTURE)), [("fields", "error")])

    def test_two_preferred_languages_is_error(self) -> None:
        self.assertEqual(audit(body("Preferred-Languages: en", "Preferred-Languages: es")), [("fields", "error")])

    def test_bug_bounty_true_is_registered(self) -> None:
        self.assertEqual(audit(body("Bug-Bounty: True")), [])
        self.assertEqual(audit(body("bug-bounty: false")), [])

    def test_bug_bounty_maybe_is_error(self) -> None:
        self.assertEqual(audit(body("Bug-Bounty: maybe")), [("values", "error")])

    def test_custom_field_is_info(self) -> None:
        self.assertEqual(audit(body("X-Custom: 1")), [("fields", "info")])

    def test_expires_before_contact_is_info_only(self) -> None:
        text = lines("Expires: " + FUTURE, "Contact: https://example.com/security")
        self.assertEqual(audit(text), [("fields", "info")])

    def test_line_without_colon_is_error(self) -> None:
        self.assertEqual(audit(body("no colon here")), [("fields", "error")])

    def test_no_space_after_colon_is_error(self) -> None:
        self.assertEqual(audit(body("Policy:https://example.com/p")), [("fields", "error")])

    def test_registry_snapshot_has_ten_fields(self) -> None:
        snapshot, registry = load_registry()
        self.assertEqual(snapshot, "2026-03-07")
        self.assertEqual(len(registry), 10)
        self.assertEqual(registry["bug-bounty"], ("Bug-Bounty", False, "2026-03-07"))
        self.assertEqual(registry["csaf"], ("CSAF", True, "2023-02-15"))


class ValueTests(unittest.TestCase):
    def test_bare_email_contact_is_error(self) -> None:
        text = lines("Contact: security" + "@example.com", "Expires: " + FUTURE)
        self.assertEqual(audit(text), [("values", "error")])

    def test_http_policy_is_error(self) -> None:
        self.assertEqual(audit(body("Policy: http://example.com/p")), [("values", "error")])

    def test_tel_contact_is_ok(self) -> None:
        self.assertEqual(audit(body("Contact: tel:+1-201-555-0123")), [])

    def test_encryption_fingerprint_is_ok(self) -> None:
        self.assertEqual(audit(body("Encryption: openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f")), [])

    def test_encryption_key_block_is_error(self) -> None:
        self.assertEqual(audit(body("Encryption: -----BEGIN PGP PUBLIC KEY BLOCK-----")), [("values", "error")])

    def test_csaf_without_provider_metadata_is_warning(self) -> None:
        self.assertEqual(audit(body("CSAF: https://example.com/csaf/index.json")), [("values", "warning")])
        self.assertEqual(audit(body("CSAF: https://example.com/csaf/provider-metadata.json")), [])

    def test_preferred_languages_list_is_ok(self) -> None:
        self.assertEqual(audit(body("Preferred-Languages: en, es, fr")), [])
        self.assertEqual(audit(body("Preferred-Languages: zh-Hant-TW")), [])

    def test_preferred_languages_english_is_error(self) -> None:
        self.assertEqual(audit(body("Preferred-Languages: english")), [("values", "error")])


class ExpiresTests(unittest.TestCase):
    def expires(self, value: str) -> List[Tuple[str, str]]:
        return audit(lines("Contact: https://example.com/security", "Expires: " + value))

    def test_stale_lower_case_z_is_error_and_info(self) -> None:
        self.assertEqual(self.expires("2021-12-31T18:37:07z"), [("expires", "error"), ("expires", "info")])

    def test_space_separator_is_warning(self) -> None:
        self.assertEqual(self.expires("2026-12-31 18:37:07Z"), [("expires", "warning")])

    def test_more_than_a_year_is_warning(self) -> None:
        self.assertEqual(self.expires("2028-01-01T00:00:00Z"), [("expires", "warning")])

    def test_month_13_is_error(self) -> None:
        self.assertEqual(self.expires("2026-13-01T00:00:00Z"), [("expires", "error")])

    def test_offset_is_converted_to_utc(self) -> None:
        self.assertEqual(self.expires("2026-12-01T01:00:00+02:00"), [("expires", "error")])
        self.assertEqual(self.expires("2026-12-01T00:00:00Z"), [])

    def test_parse_rfc3339_and_now(self) -> None:
        stamp = parse_rfc3339("2026-12-31T18:37:07.25-06:00")
        self.assertIsNotNone(stamp)
        assert stamp is not None
        self.assertEqual(stamp.utc, datetime(2027, 1, 1, 0, 37, 7))
        self.assertIsNone(parse_rfc3339("2026-02-30T00:00:00Z"))
        self.assertEqual(parse_now(NOW_TEXT), NOW)
        self.assertIsNone(parse_now("2026-12-01T00:00:00z"))
        self.assertIsNone(parse_now("2026-12-01 00:00:00Z"))


class CanonicalAndSignedTests(unittest.TestCase):
    CANON = "https://example.com/.well-known/security.txt"

    def test_matching_canonical_is_ok(self) -> None:
        self.assertEqual(audit(body("Canonical: " + self.CANON), self.CANON), [])

    def test_other_retrieval_url_is_warning(self) -> None:
        url = "https://www.example.com/.well-known/security.txt"
        self.assertEqual(audit(body("Canonical: " + self.CANON), url), [("canonical", "warning")])

    def test_http_retrieval_url_is_warning(self) -> None:
        self.assertEqual(audit(body(), "http://example.com/other.txt"), [("canonical", "warning")])

    def test_rfc_2_7_example_framing_ok_but_stale(self) -> None:
        self.assertEqual(audit(RFC_2_7), [("expires", "error"), ("expires", "info")])

    def test_signed_missing_end_line_is_error(self) -> None:
        text = RFC_2_7.replace("-----END PGP SIGNATURE-----" + NL, "")
        self.assertIn(("signed", "error"), audit(text))

    def test_signed_missing_hash_or_blank_line_is_error(self) -> None:
        text = RFC_2_7.replace("Hash: SHA256" + NL, "")
        self.assertEqual([f.line for f in findings(text) if f.check == "signed"], [2])
        no_blank = RFC_2_7.replace("SHA256" + NL + NL, "SHA256" + NL)
        self.assertIn(("signed", "error"), audit(no_blank))

    def test_signed_without_canonical_is_info(self) -> None:
        text = lines("-----BEGIN PGP SIGNED MESSAGE-----", "Hash: SHA256", "", "Contact: https://example.com/security", "Expires: " + FUTURE, "-----BEGIN PGP SIGNATURE-----", SIGNATURE, "-----END PGP SIGNATURE-----")
        self.assertEqual(audit(text), [("signed", "info")])

    def test_dash_escaped_lines_are_unescaped(self) -> None:
        text = lines("-----BEGIN PGP SIGNED MESSAGE-----", "Hash: SHA256", "", "- Contact: https://example.com/security", "Expires: " + FUTURE, "-----BEGIN PGP SIGNATURE-----", SIGNATURE, "-----END PGP SIGNATURE-----")
        self.assertEqual(audit(text), [("signed", "info")])

    def test_mixed_line_endings_are_warning(self) -> None:
        text = "Contact: https://example.com/security" + CR + NL + "Expires: " + FUTURE + NL
        self.assertEqual(audit(text), [("lines", "warning")])
        all_crlf = text.replace(NL + "Expires", CR + NL + "Expires").replace(FUTURE + NL, FUTURE + CR + NL)
        self.assertEqual(audit(all_crlf), [])


class CliAndSampleTests(unittest.TestCase):
    def test_valid_samples_exit_0(self) -> None:
        code, out, err = run(["--now", NOW_TEXT] + ["v" + str(i) for i in range(3)], {"v" + str(i): read_bytes(p) for i, p in enumerate(sample_paths("valid"))})
        self.assertEqual((code, err), (0, ""))
        self.assertIn("files: 3, errors: 0, warnings: 0, info: 0", out)

    def test_each_fail_sample_exits_1(self) -> None:
        paths = sample_paths("fail")
        self.assertGreaterEqual(len(paths), 12)
        for p in paths:
            code, out, err = run(["--now", NOW_TEXT, "f"], {"f": read_bytes(p)})
            self.assertEqual((code, err), (1, ""), p)

    def test_non_utf8_file_exits_2(self) -> None:
        code, out, err = run(["--now", NOW_TEXT, "a.txt"], {"a.txt": bytes([255, 254, 65])})
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: a.txt: not valid UTF-8" + NL)

    def test_missing_now_exits_2(self) -> None:
        code, out, err = run(["a.txt"], {"a.txt": RFC_2_6.encode("utf-8")})
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: --now YYYY-MM-DDTHH:MM:SSZ is required" + NL)

    def test_malformed_now_exits_2(self) -> None:
        code, out, err = run(["--now", "yesterday", "a.txt"], {"a.txt": b""})
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: --now must look like YYYY-MM-DDTHH:MM:SSZ" + NL)

    def test_unreadable_oversize_and_bad_flags_exit_2(self) -> None:
        self.assertEqual(run(["--now", NOW_TEXT, "gone.txt"], {})[2], "error: gone.txt: cannot read file" + NL)
        big = run(["--now", NOW_TEXT, "big.txt"], {"big.txt": b"#" * 65537})
        self.assertEqual((big[0], big[2]), (2, "error: big.txt: larger than 65536 bytes" + NL))
        for argv in (["--bogus"], ["--now", NOW_TEXT], ["--json", "--json", "--now", NOW_TEXT, "a"]):
            code, out, err = run(argv, {"a": b""})
            self.assertEqual((code, out), (2, ""))
            self.assertTrue(err.startswith("error: "))

    def test_json_output_and_exit_1(self) -> None:
        code, out, err = run(["--json", "--now", NOW_TEXT, "a.txt"], {"a.txt": lines("Expires: " + FUTURE).encode("utf-8")})
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual((data["errors"], data["warnings"], data["info"]), (1, 0, 0))
        self.assertEqual(data["files"][0]["findings"][0]["check"], "fields")

    def test_text_output_format(self) -> None:
        code, out, err = run(["--now", NOW_TEXT, "a.txt"], {"a.txt": lines("Expires: " + FUTURE).encode("utf-8")})
        expected = "a.txt:0 fields error: no Contact field; at least one is required (section 2.5.3)" + NL + "files: 1, errors: 1, warnings: 0, info: 0" + NL
        self.assertEqual(out, expected)


if __name__ == "__main__":
    unittest.main()
