"""The four searches that need nothing written down, against logs we did not write.

Splunk publishes them to test detections with (github.com/splunk/attack_data, Apache-2.0). They come from
test accounts, so this says nothing about how often a real company would be disturbed. They are
downloaded on the first run and checked against the fingerprint in outside.json.
"""

import hashlib
import json
import urllib.request
from pathlib import Path

import pytest
from splunk import load, search
from written import RUN, SIGNALS

HERE = Path(__file__).resolve().parent
OUTSIDE = json.loads((HERE / "outside.json").read_text("utf-8"))
NEED_NOTHING = ("found-by-others", "logs-off", "looking-around", "new-way-in")


def fetch(file: dict) -> list[dict]:
    kept = HERE / ".downloads" / file["sha256"]
    if not kept.exists():
        kept.parent.mkdir(exist_ok=True)
        with urllib.request.urlopen(f"{OUTSIDE['from']}/{file['path']}", timeout=60) as answer:
            kept.write_bytes(answer.read())
    content = kept.read_bytes()
    assert hashlib.sha256(content).hexdigest() == file["sha256"], f"{file['path']} is not the file we looked at"
    return [json.loads(line) for line in content.decode().splitlines() if line.strip()]


@pytest.mark.parametrize("file", OUTSIDE["files"], ids=lambda file: file["about"])
def test_outside(file):
    events, source = fetch(file), f"{RUN} {file['path']}"
    assert len(events) == file["events"]
    load(events, source)
    noticed = {}
    for name in NEED_NOTHING:
        # They were written years ago and arrive now, so "in the last hour" has to be the hour they happened in.
        spl = SIGNALS[name].spl.replace("`cloudtrail`", f'`cloudtrail` source="{source}"')
        spl = spl.replace("`arrived(10m)`", "").replace("`arrived(60m)`", "")
        hours = sorted({e["eventTime"][:13] for e in events}) if file.get("hour_by_hour") else [None]
        who = set()
        for hour in hours:
            when = (f"{hour}:00:00Z", f"{hour}:59:59Z") if hour else ("0", "now")
            who |= {row["who"] for row in search(spl, *when)}
        if who:
            noticed[name] = sorted(who)
    assert noticed == file["noticed"]
