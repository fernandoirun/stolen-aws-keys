"""Read what each search says and what it is expected to answer, and ask Splunk."""

import json
import re
import time
from pathlib import Path

from events import records
from splunk import APP, call, load, note, search

ROOT = Path(__file__).resolve().parent.parent
RUN = str(int(time.time()))


def one_by_one(cases: list[dict]) -> list[dict]:
    """ "each_alone": every name in the list has to be noticed without the help of the others."""
    whole = []
    for case in cases:
        if not case.get("each_alone"):
            whole.append(case)
            continue
        for entry in case["calls"]:
            for name in entry.get("each", [entry.get("do")]):
                alone = {k: v for k, v in entry.items() if k != "each"} | {"do": name}
                whole.append(case | {"case": f"{case['case']}: {name}", "calls": [alone]})
    return whole


class Search:
    """A folder with search.spl, about.json and events.json. Each case is loaded under a name of its own."""

    def __init__(self, folder: str) -> None:
        self.name = folder.split("/")[-1]
        self.spl = (ROOT / folder / "search.spl").read_text("utf-8")
        self.about = json.loads((ROOT / folder / "about.json").read_text("utf-8"))
        self.cases = one_by_one(json.loads((ROOT / folder / "events.json").read_text("utf-8")))
        for number, case in enumerate(self.cases):
            case["source"] = f"{RUN} {self.name} {number}"

    def load(self) -> None:
        for case in self.cases:
            if "calls" in case:
                load(records(case["calls"], label=case["source"]), case["source"])
            noticed = case.get("already_noticed", []) if "calls" in case else case["signals"]
            if noticed:
                now = int(time.time())
                seen = {"first_seen": now - 900, "last_seen": now - 300, "who": "somebody", "signal": "anything", "weight": 1}
                note([seen | s | {"noticed": now - 60 * s.get("noticed", 2)} for s in noticed], case["source"])


SIGNALS = {name: Search(f"signals/{name}") for name in sorted(p.name for p in (ROOT / "signals").iterdir())}
FAMILY = Search("family")
CASE = Search("alerts/one-case-per-theft")
QUIET = Search("alerts/logs-went-quiet")
REPORT = Search("reports/what-to-switch-off")


def ask(spl: str, case: dict, earliest: str = "-7d") -> list[dict]:
    """The search as it is shipped, looking only at the events of this case."""
    for name in ("`cloudtrail`", "`signals`"):
        spl = spl.replace(name, f'{name} source="{case["source"]}"')
    if case.get("as_it_happened"):  # all the events arrive together, so when they happened stands in for when they arrived
        spl = re.sub(r"`arrived\((\w+)\)`", r"earliest=-\1", spl)
    return search(spl, earliest)


def family_on_schedule(yes: bool) -> None:
    """The scheduled search writes the list of who came from whom. In the middle of a test it would be somebody else's list."""
    call(f"{APP}/saved/searches/Key%20Watch%20-%20Who%20came%20from%20whom", {"is_scheduled": int(yes)})


NOBODY = ["nobody", "nothing", "a line that is always there, because Splunk deletes an empty list", "nobody"]


def set_family(rows: list[list]) -> None:
    """[born, parent, how, belongs to, minutes ago]"""
    names = ("born", "parent", "how", "belongs_to", "born_at")
    now = int(time.time())
    rows = [*rows, NOBODY]
    known = [dict(zip(names, [*row[:4], now - 60 * (row[4] if len(row) > 4 else 60)], strict=True)) for row in rows]
    data = json.dumps(json.dumps(known))
    search(f"| makeresults format=json data={data} | table {', '.join(names)} | outputlookup key_family")


def signal_is_right(spl: str, case: dict) -> tuple[bool, object]:
    """A case only gives the name of the signal when the search has more than one."""
    found = sorted((r["key"], int(r["weight"]), r["signal"]) for r in ask(spl, case))
    expected = sorted(case["signals"])
    return len(found) == len(expected) and all(list(f)[: len(e)] == e for f, e in zip(found, expected, strict=True)), found


def family_is_right(spl: str, case: dict) -> tuple[bool, object]:
    set_family(case.get("already", []))
    ask(spl, case)
    found = sorted([r["born"], r["parent"], r["how"], r["belongs_to"]] for r in search("| inputlookup key_family"))
    return found == sorted([*case["family"], NOBODY]), found


def case_is_right(spl: str, case: dict) -> tuple[bool, object]:
    found = {r["root"]: int(r["weight"]) for r in ask(spl, case, CASE.about["earliest"])}
    return found == case["cases"], found


def quiet_is_right(spl: str, case: dict) -> tuple[bool, object]:
    found = ask(spl, case, QUIET.about["earliest"])
    return bool(found) == case["quiet"], found


def report_is_right(spl: str, case: dict) -> tuple[bool, object]:
    set_family(case["family"])
    found = [r["command"] for r in ask(spl.replace("$key$", case["key"]), case)]
    return found == case["commands"], found
