"""Spoil every search on purpose, one part at a time, and see that some test notices.

Each word of each list is taken out in turn, and then each change written in about.json ("spoil"). When
the cases still come out right, nothing was looking at that part of the search, and that is a failure.
"""

import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor

from written import (
    CASE,
    FAMILY,
    REPORT,
    SIGNALS,
    Search,
    case_is_right,
    family_is_right,
    family_on_schedule,
    report_is_right,
    set_family,
    signal_is_right,
)


def ways(one: Search) -> list[tuple[str, str, str]]:
    """What was spoiled, the word that is missing, and the search as it is left."""
    found = []
    for inside in re.finditer(r"\bIN \(([^)]*)\)", one.spl):
        words = [w.strip() for w in inside[1].split(",")]
        for word in words:
            left = ", ".join(w for w in words if w != word)
            found.append((f"without {word}", word.strip('"'), one.spl[: inside.start(1)] + left + one.spl[inside.end(1) :]))
    for old, new in one.about.get("spoil", []):
        if one.spl.count(old) != 1:
            raise SystemExit(f"{one.name}: about.json spoils {old!r}, which is there {one.spl.count(old)} times")
        found.append((f"{old!r} -> {new!r}", "", one.spl.replace(old, new)))
    return found


def unnoticed(one: Search, is_right, pool: ThreadPoolExecutor | None = None) -> list[str]:
    def noticed(way: tuple[str, str, str]) -> bool:
        _, word, spl = way
        return any(not is_right(spl, case)[0] for case in one.cases if word in json.dumps(case))

    already_wrong = [case["case"] for case in one.cases if not is_right(one.spl, case)[0]]
    if already_wrong:
        raise SystemExit(f"{one.name} is wrong before spoiling anything: {already_wrong}")
    spoiled = ways(one)
    answers = list(pool.map(noticed, spoiled) if pool else map(noticed, spoiled))
    print(f"{one.name}: {sum(answers)} of {len(spoiled)} mistakes noticed", flush=True)
    return [f"{one.name}: {what}" for (what, _, _), seen in zip(spoiled, answers, strict=True) if not seen]


if __name__ == "__main__":
    family_on_schedule(False)
    with ThreadPoolExecutor(6) as workers:
        list(workers.map(lambda one: one.load(), [*SIGNALS.values(), FAMILY, CASE, REPORT]))
        # One at a time: they all write the same list.
        missed = unnoticed(FAMILY, family_is_right) + unnoticed(REPORT, report_is_right)
        set_family(FAMILY.cases[0]["family"])
        for signal in SIGNALS.values():
            missed += unnoticed(signal, signal_is_right, workers)
        missed += unnoticed(CASE, case_is_right, workers)
    if missed:
        sys.exit("\n".join(["\nNo test looks at this:", *missed]))
