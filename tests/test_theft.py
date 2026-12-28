"""A theft in the middle of an ordinary day, from the events to the message that leaves Splunk.

Nothing is run by hand here. The events go in, Splunk's own scheduler runs the app exactly as it is
installed, and a small web server on this side waits for the alert. It takes about fifteen minutes.
"""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from events import records
from splunk import APP, call, load, search
from written import RUN, family_on_schedule

HERE = Path(__file__).resolve().parent
# Where the container finds this computer.
LISTENER = os.environ.get("ALERTS_TO", "http://host.docker.internal:8099/")
STOLEN, DECOY = "AKIAWEBPHOTOSEXAMPLE", "AKIASPAREKEYSEXAMPLE"


def test_a_first_day_with_nothing_to_remember():
    """Splunk deletes a list when a search leaves nothing in it, and the other searches need this one to exist."""
    search('| savedsearch "Key Watch - Who came from whom"')
    assert search('| makeresults | eval key="somebody" | `oldest_ancestor` | table root') == [{"root": "somebody"}]


@pytest.fixture(scope="module")
def alerts() -> list[dict]:
    """Everything that reached the web server until the case was complete, and in the round after that."""
    received = []

    class Phone(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["result"])
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_: object) -> None:
            pass

    server = HTTPServer(("0.0.0.0", 8099), Phone)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    path = f"{APP}/saved/searches/Key%20Watch%20-%20One%20case%20per%20theft"
    call(path, {"actions": "webhook", "action.webhook.param.url": LISTENER})
    family_on_schedule(True)
    # The worst moment: the list of who came from whom has just been written, and the signals are next.
    while not 10 <= time.time() % 300 <= 40:
        time.sleep(1)
    for name in ("ordinary-day", "theft"):
        load(records(json.loads((HERE / f"{name}.json").read_text("utf-8")), label=name), f"{RUN} {name}")
    load(records([{"as": "old-invoices", "do": "sts:GetCallerIdentity"}], label="decoy"), f"{RUN} decoy")
    limit = time.monotonic() + 660
    while time.monotonic() < limit and not any("it is not over yet" in a["signals"] for a in received):
        time.sleep(2)
    time.sleep(330)  # one more round, in which it has to keep quiet
    server.shutdown()
    return received


def about(root: str, alerts: list[dict]) -> list[dict]:
    return [a for a in alerts if a["root"] == root]


def test_one_case_for_each_theft_and_nobody_else(alerts):
    assert {a["root"] for a in alerts} == {STOLEN, DECOY}


def test_it_does_not_repeat_itself(alerts):
    told = [(a["root"], a["signals"]) for a in alerts]
    assert len(told) == len(set(told))


def test_it_tells_the_whole_story(alerts):
    last = about(STOLEN, alerts)[-1]
    assert set(last["signals"].split(", ")) == {
        "used from the wrong place",
        "a new way in",
        "a key nobody wrote down",
        "the logs were touched",
        "something we never use",
        "it is not over yet",
    }
    assert set(last["keys"]) == {STOLEN, "AKIATHIEFMADEEXAMPLE", "ASIAFEDERATEDEXAMPLE", "ASIATHIEFWEB2EXAMPLE"}
    assert set(last["who"]) == {"web-photos", "support-aws"}
    assert set(last["came_from"]) == {"192.0.2.66", "192.0.2.67"}
    assert "iam:CreateAccessKey" in last["did"]
    assert len(last["did"]) == len(set(last["did"]))


def test_the_decoy(alerts):
    assert [(a["who"], a["signals"]) for a in about(DECOY, alerts)] == [("old-invoices", "the decoy was used")]


def test_the_ordinary_day_was_silent(alerts):
    everybody = {r["who"] for r in search("index=key_watch source=Key* | stats count by who", "-1h")}
    assert everybody == {"web-photos", "support-aws", "old-invoices"}


def test_what_to_switch_off(alerts):
    found = [r["command"] for r in search(f'| savedsearch "Key Watch - What to switch off" key="{STOLEN}"')]
    assert found == [
        f"aws iam update-access-key --user-name web-photos --access-key-id {STOLEN} --status Inactive",
        "aws iam put-user-policy --user-name web-photos --policy-name RevokeOldSessions"
        " --policy-document file://revoke-before-now.json",
        "aws iam update-access-key --user-name support-aws --access-key-id AKIATHIEFMADEEXAMPLE --status Inactive",
        "aws iam attach-user-policy --user-name support-aws --policy-arn arn:aws:iam::aws:policy/AWSDenyAll",
    ]
