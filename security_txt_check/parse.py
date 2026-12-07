from dataclasses import dataclass
from typing import List, Tuple

from .model import CR, NL, TAB, Finding

BEGIN_SIGNED = "-----BEGIN PGP SIGNED MESSAGE-----"
BEGIN_SIG = "-----BEGIN PGP SIGNATURE-----"
END_SIG = "-----END PGP SIGNATURE-----"


@dataclass
class Field:
    name: str
    value: str
    line: int


@dataclass
class Parsed:
    fields: List[Field]
    findings: List[Finding]
    signed: bool


def split_lines(text: str) -> Tuple[List[str], List[Finding]]:
    pieces = text.split(NL)
    terminated = pieces[:-1]
    last = pieces[-1]
    kinds = [p.endswith(CR) for p in terminated]
    findings: List[Finding] = []
    if any(kinds) and not all(kinds):
        idx = [i for i, k in enumerate(kinds) if k != kinds[0]][0]
        msg = "mixed CRLF and LF line endings (section 2.2 allows either; reported erratum 7743 argues for one kind per file)"
        findings.append(Finding(idx + 1, "lines", "warning", msg))
    lines = [p[:-1] if p.endswith(CR) else p for p in terminated]
    if last != "":
        lines.append(last[:-1] if last.endswith(CR) else last)
    return lines, findings


def valid_name(name: str) -> bool:
    return name != "" and all(33 <= ord(c) <= 126 and c != ":" for c in name)


def signed_body(lines: List[str], findings: List[Finding]) -> List[Tuple[int, str]]:
    n = len(lines)
    i = 1
    hashes = 0
    while i < n and lines[i].startswith("Hash: "):
        hashes += 1
        i += 1
    if hashes == 0:
        findings.append(Finding(2, "signed", "error", "missing a Hash: header line after the cleartext header"))
    if i < n and lines[i] == "":
        i += 1
    else:
        findings.append(Finding(i + 1, "signed", "error", "missing the blank line before the signed text"))
    j = i
    while j < n and lines[j] != BEGIN_SIG:
        j += 1
    if j >= n:
        findings.append(Finding(n, "signed", "error", "missing the " + BEGIN_SIG + " line"))
    elif END_SIG not in lines[j + 1:]:
        findings.append(Finding(n, "signed", "error", "missing the " + END_SIG + " line"))
    body: List[Tuple[int, str]] = []
    for k in range(i, j):
        text = lines[k]
        if text.startswith("- "):
            text = text[2:]
        body.append((k + 1, text))
    return body


def parse_text(text: str) -> Parsed:
    lines, findings = split_lines(text)
    signed = bool(lines) and lines[0] == BEGIN_SIGNED
    if signed:
        body = signed_body(lines, findings)
    else:
        body = [(i + 1, t) for i, t in enumerate(lines)]
    fields: List[Field] = []
    for number, raw in body:
        text_line = raw.rstrip(" " + TAB)
        if text_line == "" or text_line.startswith("#"):
            continue
        pos = text_line.find(":")
        name = text_line[:pos] if pos > 0 else ""
        if not valid_name(name):
            findings.append(Finding(number, "fields", "error", "line is not blank, a comment or Name: value"))
            continue
        rest = text_line[pos + 1:]
        if rest.strip() == "":
            findings.append(Finding(number, "fields", "error", name + " has no value"))
        elif rest[:1] != " " or rest[1:2] == " " or rest[1:2] == TAB:
            findings.append(Finding(number, "fields", "error", name + ": expected exactly one space after the colon"))
        fields.append(Field(name, rest.strip(), number))
    return Parsed(fields, findings, signed)
