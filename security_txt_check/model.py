from dataclasses import dataclass

MAX_BYTES = 65536
NL = chr(10)
CR = chr(13)
TAB = chr(9)
DIGITS = "0123456789"
LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
CHECKS = ("lines", "signed", "fields", "values", "expires", "canonical")
SEVERITIES = ("error", "warning", "info")


class InputError(Exception):
    pass


@dataclass
class Finding:
    line: int
    check: str
    severity: str
    message: str
