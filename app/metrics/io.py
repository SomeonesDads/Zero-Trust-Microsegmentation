"""Artifact readers reject nonfinite JSON and retain rotated stream order."""
import json
import math
from pathlib import Path
import re
from datetime import datetime


def reject_constant(value):
    raise ValueError("nonfinite JSON number: " + value)


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("nonfinite JSON number")
    return result


def read_json(path):
    return json.loads(Path(path).read_text(), parse_constant=reject_constant, parse_float=finite_float)


def records(path):
    path = Path(path)
    if not path.exists():
        return
    with path.open() as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line, parse_constant=reject_constant, parse_float=finite_float)


def stream(directory, name):
    directory = Path(directory)
    parts = sorted(directory.glob(name + ".*.jsonl"), key=lambda p: int(p.name.split(".")[-2]), reverse=True)
    for path in parts + [directory / (name + ".jsonl")]:
        yield from records(path)


def wall(value):
    if value is None:
        return None
    value = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
    value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value)
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("metric timestamps require a UTC offset")
    return result.timestamp()
