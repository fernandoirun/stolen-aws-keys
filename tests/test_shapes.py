"""The invented events look like real ones: they have no field that a real CloudTrail record does not have.

Compared with attacks that Datadog carried out in its own account and published (Stratus Red Team,
Apache-2.0) and with Splunk's logs in outside.json. Splunk is not needed for this one. The calls with
parameters that are in none of those files are listed in shapes.json, written from the AWS documentation.
The names of the calls are checked too, against the list that AWS publishes with its own library.
"""

import json
import urllib.request
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path

import botocore.session
from events import records
from test_outside import OUTSIDE, fetch
from written import FAMILY, QUIET, SIGNALS

HERE = Path(__file__).resolve().parent
SHAPES = json.loads((HERE / "shapes.json").read_text("utf-8"))


def fields(value: object, path: str) -> Iterator[str]:
    if isinstance(value, dict) and value:
        for name, inside in value.items():
            yield from fields(inside, f"{path}.{name}")
    else:
        yield path


def parts(event: dict) -> Iterator[tuple[str, str]]:
    """Every field, next to what it depends on: who is asking, or what is being asked."""
    call = f"{event['eventSource'].split('.')[0]}:{event['eventName']}"
    yield from (("any event", name) for name in event)
    yield from ((event["userIdentity"].get("type", "nobody"), path) for path in fields(event["userIdentity"], "userIdentity"))
    for name in ("requestParameters", "responseElements"):
        if event.get(name):
            yield from ((call, path) for path in fields(event[name], name))


def real_events() -> Iterator[dict]:
    for name in SHAPES["files"]:
        with urllib.request.urlopen(f"{SHAPES['from']}/{name}", timeout=60) as answer:
            yield from json.load(answer)
    for file in OUTSIDE["files"]:
        yield from fetch(file)


def invented_events() -> list[dict]:
    written = [call for one in [*SIGNALS.values(), FAMILY, QUIET] for case in one.cases for call in case["calls"]]
    written += [call for name in ("theft", "ordinary-day") for call in json.loads((HERE / f"{name}.json").read_text("utf-8"))]
    return records(written)


def test_no_invented_call():
    """A detection with a misspelt name finds nothing, and its test would too if it were misspelt the same way."""
    aws = botocore.session.get_session()
    services, known = aws.get_available_services(), {}
    unknown = set()
    for service, name in {(event["eventSource"].split(".")[0], event["eventName"]) for event in invented_events()}:
        if service not in known:
            models = [aws.get_service_model(s) for s in services if s.startswith(service)]
            known[service] = {operation for model in models for operation in model.operation_names}
        if name not in known[service]:
            unknown.add(f"{service}:{name}")
    assert unknown == set(SHAPES["not_in_the_library"])


def test_no_invented_field():
    real = defaultdict(set)
    for event in real_events():
        for about, path in parts(event):
            real[about].add(path)
    unseen = set()
    for event in invented_events():
        for about, path in parts(event):
            if path not in real.get(about, ()):
                unseen.add(about if about not in real else f"{about} {path}")
    assert unseen == set(SHAPES["written_from_the_documentation"])
