from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Optional

from .model import DIGITS


@dataclass
class Stamp:
    utc: datetime
    lower: bool
    space: bool


def num(text: str) -> Optional[int]:
    if text == "" or any(c not in DIGITS for c in text):
        return None
    return int(text)


def parse_rfc3339(s: str) -> Optional[Stamp]:
    """Parse an RFC 3339 date-time (section 5.6); lower-case t and z and a space are reported, not rejected."""
    if len(s) < 20 or s[10] not in "Tt " or s[4] != "-" or s[7] != "-" or s[13] != ":" or s[16] != ":":
        return None
    year, month, day = num(s[0:4]), num(s[5:7]), num(s[8:10])
    hour, minute, second = num(s[11:13]), num(s[14:16]), num(s[17:19])
    if None in (year, month, day, hour, minute, second):
        return None
    assert year is not None and month is not None and day is not None
    assert hour is not None and minute is not None and second is not None
    rest = s[19:]
    if rest.startswith("."):
        k = 1
        while k < len(rest) and rest[k] in DIGITS:
            k += 1
        if k == 1:
            return None
        rest = rest[k:]
    lower = s[10] == "t"
    offset = 0
    if rest in ("Z", "z"):
        lower = lower or rest == "z"
    elif len(rest) == 6 and rest[0] in "+-" and rest[3] == ":":
        oh, om = num(rest[1:3]), num(rest[4:6])
        if oh is None or om is None or oh > 23 or om > 59:
            return None
        offset = (oh * 60 + om) * (1 if rest[0] == "+" else -1)
    else:
        return None
    if hour > 23 or minute > 59 or second > 60:
        return None
    try:
        day_value = date(year, month, day)
    except ValueError:
        return None
    moment = datetime(day_value.year, day_value.month, day_value.day, hour, minute, min(second, 59))
    return Stamp(moment - timedelta(minutes=offset), lower, s[10] == " ")


def parse_now(s: str) -> Optional[datetime]:
    """The declared clock: exactly YYYY-MM-DDTHH:MM:SSZ."""
    stamp = parse_rfc3339(s)
    if stamp is None or len(s) != 20 or s[10] != "T" or s[19] != "Z":
        return None
    return stamp.utc
