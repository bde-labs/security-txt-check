import json
import sys
from typing import Any, Callable, Dict, List, Optional

from .checks import audit_text
from .model import MAX_BYTES, NL, Finding, InputError
from .stamp import parse_now

USAGE = "error: expected [--json] --now YYYY-MM-DDTHH:MM:SSZ [--url URL] FILE..."


def read_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(MAX_BYTES + 1)


def decode(path: str, data: bytes) -> str:
    if len(data) > MAX_BYTES:
        raise InputError("larger than " + str(MAX_BYTES) + " bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("not valid UTF-8")


def fail(message: str) -> int:
    sys.stderr.write(message + NL)
    return 2


def main(argv: List[str], read: Optional[Callable[[str], bytes]] = None) -> int:
    reader = read or read_file
    as_json = False
    now_text: Optional[str] = None
    url: Optional[str] = None
    paths: List[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--json" and not as_json:
            as_json = True
        elif a == "--now" and now_text is None and i + 1 < len(argv):
            i += 1
            now_text = argv[i]
        elif a == "--url" and url is None and i + 1 < len(argv):
            i += 1
            url = argv[i]
        elif a.startswith("--") or a == "":
            return fail(USAGE)
        else:
            paths.append(a)
        i += 1
    if now_text is None:
        return fail("error: --now YYYY-MM-DDTHH:MM:SSZ is required")
    now = parse_now(now_text)
    if now is None:
        return fail("error: --now must look like YYYY-MM-DDTHH:MM:SSZ")
    if not paths:
        return fail(USAGE)
    texts: List[str] = []
    for p in paths:
        try:
            texts.append(decode(p, reader(p)))
        except OSError:
            return fail("error: " + p + ": cannot read file")
        except InputError as exc:
            return fail("error: " + p + ": " + str(exc))
    results: List[List[Finding]] = [audit_text(t, now, url) for t in texts]
    counts = {"error": 0, "warning": 0, "info": 0}
    for found in results:
        for f in found:
            counts[f.severity] += 1
    if as_json:
        shown: List[Dict[str, Any]] = []
        for p, found in zip(paths, results):
            shown.append({"file": p, "findings": [vars(f) for f in found]})
        print(json.dumps({"files": shown, "errors": counts["error"], "warnings": counts["warning"], "info": counts["info"]}, sort_keys=True))
    else:
        for p, found in zip(paths, results):
            for f in found:
                print(p + ":" + str(f.line) + " " + f.check + " " + f.severity + ": " + f.message)
        print("files: " + str(len(paths)) + ", errors: " + str(counts["error"]) + ", warnings: " + str(counts["warning"]) + ", info: " + str(counts["info"]))
    return 1 if counts["error"] else 0
