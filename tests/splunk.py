"""The few calls to Splunk's REST API that the tests need. Only the standard library.

Any message Splunk gives that is not plain information is an error here. A search with a misspelt
lookup or a broken macro still answers "200 OK" with no results, which looks exactly like silence.
"""

import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64encode

URL = os.environ.get("SPLUNK_URL", "https://127.0.0.1:8089")
APP = "/servicesNS/nobody/key_watch"
HARMLESS = "No results to summary index."  # what "collect" says when there was nothing to keep
# The container makes its own certificate when it starts, so there is nobody to check it against.
UNCHECKED = ssl._create_unverified_context()  # only ever used against 127.0.0.1


def call(path: str, form: dict | None = None, body: bytes | None = None, method: str | None = None) -> dict:
    data = body if body is not None else (urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None)
    login = b64encode(f"admin:{os.environ['SPLUNK_PASSWORD']}".encode()).decode()
    request = urllib.request.Request(URL + path, data, {"Authorization": f"Basic {login}"}, method=method)
    limit = time.monotonic() + 90
    while True:
        try:
            with urllib.request.urlopen(request, timeout=120, context=UNCHECKED) as answer:
                text, kind = answer.read().decode(), answer.headers.get_content_type()
            return json.loads(text) if kind == "application/json" else {}
        except urllib.error.HTTPError as error:
            reason = error.read().decode()[:1500]
            # Splunk only runs a few searches at a time on a small computer, and the app's own ones count too.
            if error.code != 503 or "concurrent" not in reason or time.monotonic() > limit:
                raise RuntimeError(f"Splunk refused {path}: {error.code}\n{reason}") from error
            time.sleep(0.5)


def search(spl: str, earliest: str = "-31d", latest: str = "now") -> list[dict]:
    spl = spl.strip()
    answer = call(
        f"{APP}/search/v2/jobs",
        {
            "search": spl if spl.startswith("|") else f"search {spl}",
            "exec_mode": "oneshot",
            "output_mode": "json",
            "count": 0,
            "earliest_time": earliest,
            "latest_time": latest,
        },
    )
    complaints = [m["text"] for m in answer.get("messages", []) if m["type"] not in ("INFO", "DEBUG") and m["text"] != HARMLESS]
    if complaints:
        raise RuntimeError(f"Splunk complained: {complaints}\n{spl[:600]}")
    return answer["results"]


def load(records: list[dict], source: str) -> None:
    """Send CloudTrail records, one on each line, as the add-on for AWS leaves them."""
    query = urllib.parse.urlencode({"index": "aws", "sourcetype": "aws:cloudtrail", "source": source, "host": "test"})
    for start in range(0, len(records), 500):
        lines = "\n".join(json.dumps(r, separators=(",", ":")) for r in records[start : start + 500])
        call(f"/services/receivers/simple?{query}", body=lines.encode() + b"\n")
    wait_for("aws", source, len(records))


def note(signals: list[dict], source: str) -> None:
    """Leave signals in key_watch the way a scheduled search does."""
    data = json.dumps(json.dumps(signals))
    rows = f"| makeresults format=json data={data} | eval _time=noticed | fields - noticed, _raw"
    search(f'{rows} | collect index=key_watch source="{source}"')
    wait_for("key_watch", source, len(signals))


def wait_for(index: str, source: str, expected: int) -> None:
    """Splunk says "received" before anybody can search it. This waits until every event can be."""
    found = 0
    for _ in range(120):
        found = int(search(f'index={index} source="{source}" | stats count', "0", "+1d")[0]["count"])
        if found == expected:
            return
        time.sleep(0.5)
    raise RuntimeError(f"{source}: {found} of {expected} events can be searched after a minute")
