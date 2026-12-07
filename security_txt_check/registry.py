import json
import os
from typing import Dict, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))


def load_registry() -> Tuple[str, Dict[str, Tuple[str, bool, str]]]:
    """Return the snapshot date and a map lower-case name -> (name, multiple, added)."""
    with open(os.path.join(HERE, "registry.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    fields: Dict[str, Tuple[str, bool, str]] = {}
    for item in data["fields"]:
        fields[item["name"].lower()] = (item["name"], bool(item["multiple"]), item["added"])
    return data["snapshot"], fields
