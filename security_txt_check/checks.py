from datetime import datetime, timedelta
from typing import Dict, List, Optional

from .model import CHECKS, DIGITS, LETTERS, SEVERITIES, TAB, Finding
from .parse import Field, parse_text
from .registry import load_registry
from .stamp import parse_rfc3339

URI_FIELDS = ("acknowledgments", "canonical", "contact", "csaf", "encryption", "hiring", "policy")
ORDER = ("contact", "expires", "preferred-languages")
KEY_MARK = "BEGIN PGP PUBLIC KEY BLOCK"


def scheme_of(value: str) -> str:
    pos = value.find(":")
    if pos < 1 or value[0] not in LETTERS:
        return ""
    head = value[:pos]
    if any(c not in LETTERS + DIGITS + "+-." for c in head):
        return ""
    return head


def is_uri(value: str) -> bool:
    head = scheme_of(value)
    return " " not in value and head != "" and len(value) > len(head) + 1


def lang_tag_ok(tag: str) -> bool:
    parts = tag.split("-")
    if not (2 <= len(parts[0]) <= 3 and all(c in LETTERS for c in parts[0])):
        return False
    return all(1 <= len(p) <= 8 and all(c in LETTERS + DIGITS for c in p) for p in parts[1:])


def check_fields(fields: List[Field], out: List[Finding]) -> None:
    _, registry = load_registry()
    seen: Dict[str, List[Field]] = {}
    for f in fields:
        seen.setdefault(f.name.lower(), []).append(f)
    for key, items in seen.items():
        if key not in registry:
            out.append(Finding(items[0].line, "fields", "info", "unregistered field " + items[0].name + "; researchers must ignore it (section 2.4)"))
        elif not registry[key][1] and len(items) > 1:
            msg = registry[key][0] + " appears " + str(len(items)) + " times; the registry allows one"
            out.append(Finding(items[1].line, "fields", "error", msg))
    if "contact" not in seen:
        out.append(Finding(0, "fields", "error", "no Contact field; at least one is required (section 2.5.3)"))
    if "expires" not in seen:
        out.append(Finding(0, "fields", "error", "no Expires field; exactly one is required (section 2.5.5)"))
    first = {k: seen[k][0].line for k in ORDER if k in seen}
    late = [k for i, k in enumerate(ORDER) for later in ORDER[i + 1:] if k in first and later in first and first[later] < first[k]]
    if late:
        msg = "fields are not in the literal ABNF order Contact, Expires, Preferred-Languages; the prose says order is free, so this is only a note"
        out.append(Finding(min(first[k] for k in first), "fields", "info", msg))


def check_values(fields: List[Field], out: List[Finding]) -> None:
    for f in fields:
        key = f.name.lower()
        value = f.value
        if value == "":
            continue
        if key == "bug-bounty":
            if value.lower() not in ("true", "false"):
                out.append(Finding(f.line, "values", "error", "Bug-Bounty must be True or False"))
        elif key == "preferred-languages":
            for tag in value.split(","):
                if not lang_tag_ok(tag.strip(" " + TAB)):
                    out.append(Finding(f.line, "values", "error", "invalid language tag '" + tag.strip(" " + TAB) + "'"))
        elif key in URI_FIELDS:
            check_uri(f, out)


def check_uri(f: Field, out: List[Finding]) -> None:
    key = f.name.lower()
    if key == "encryption" and KEY_MARK in f.value:
        out.append(Finding(f.line, "values", "error", "Encryption must be a URI to a key; keys must not appear in this field"))
    elif not is_uri(f.value):
        out.append(Finding(f.line, "values", "error", f.name + " must be a URI with a scheme such as mailto:, tel: or https:"))
    elif scheme_of(f.value).lower() == "http":
        out.append(Finding(f.line, "values", "error", f.name + " web URI must start with https://"))
    elif key == "csaf" and not f.value.endswith("provider-metadata.json"):
        out.append(Finding(f.line, "values", "warning", "CSAF value should end in provider-metadata.json"))


def check_expires(fields: List[Field], now: datetime, out: List[Finding]) -> None:
    items = [f for f in fields if f.name.lower() == "expires" and f.value != ""]
    if not items:
        return
    f = items[0]
    stamp = parse_rfc3339(f.value)
    if stamp is None:
        out.append(Finding(f.line, "expires", "error", "Expires '" + f.value + "' is not an RFC 3339 date-time"))
        return
    if stamp.lower:
        out.append(Finding(f.line, "expires", "info", "lower-case t or z is valid in RFC 3339 section 5.6; reported erratum 7264 asks for upper-case and is not verified"))
    if stamp.space:
        out.append(Finding(f.line, "expires", "warning", "a space instead of T is allowed by the RFC 3339 prose for readability, not by its ABNF"))
    if stamp.utc < now:
        out.append(Finding(f.line, "expires", "error", "Expires " + f.value + " is before --now (stale, RFC 3339 section 5.3)"))
    elif stamp.utc > now + timedelta(days=365):
        out.append(Finding(f.line, "expires", "warning", "Expires is more than 365 days after --now; less than a year is recommended"))


def check_canonical(fields: List[Field], signed: bool, url: Optional[str], out: List[Finding]) -> None:
    canon = [f.value for f in fields if f.name.lower() == "canonical"]
    if url is not None:
        if canon and url not in canon:
            out.append(Finding(0, "canonical", "warning", "retrieval URL " + url + " is not listed in Canonical; the contents SHOULD NOT be trusted (section 2.5.2)"))
        if not url.startswith("https://") or not url.endswith("/security.txt"):
            out.append(Finding(0, "canonical", "warning", "retrieval URL should be https and end with /.well-known/security.txt (or the legacy /security.txt)"))
    if signed and not canon:
        out.append(Finding(0, "signed", "info", "signed file has no Canonical field; it is recommended for signed files (section 2.3)"))


def audit_text(text: str, now: datetime, url: Optional[str]) -> List[Finding]:
    parsed = parse_text(text)
    out = list(parsed.findings)
    check_fields(parsed.fields, out)
    check_values(parsed.fields, out)
    check_expires(parsed.fields, now, out)
    check_canonical(parsed.fields, parsed.signed, url, out)
    out.sort(key=lambda f: (f.line, CHECKS.index(f.check), SEVERITIES.index(f.severity), f.message))
    return out
