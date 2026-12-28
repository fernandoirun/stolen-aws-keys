"""Write app/default/savedsearches.conf from the folders, so that what is tested is what gets installed.

python3 scripts/build_app.py            write it
python3 scripts/build_app.py --check    fail if somebody changed one and forgot the other
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONF = ROOT / "app/default/savedsearches.conf"
HEADER = "# Written by scripts/build_app.py from signals/, family/, alerts/ and reports/. Change those instead.\n"
# Every five minutes, one after another: who came from whom, the signals, who came from whom again, the cases.
# The second time is for what arrived in between: without it, one theft could come out as three.
FAMILY = ",".join(str(minute) for minute in range(60) if minute % 5 in (0, 2)) + " * * * *"
SIGNAL = "1-56/5 * * * *"


def read(folder: Path) -> tuple[dict, str]:
    return json.loads((folder / "about.json").read_text("utf-8")), (folder / "search.spl").read_text("utf-8").strip()


def stanza(folder: Path, settings: dict) -> str:
    about, spl = read(folder)
    lines = [f"[Key Watch - {about['title']}]", f"description = {about['says']}"]
    lines += [f"{name} = {value}" for name, value in settings.items()]
    return "\n".join([*lines, "search = " + spl.replace("\n", "\\\n")]) + "\n"


def scheduled(cron: str, earliest: str) -> dict:
    # realtime_schedule = 0: after a busy spell Splunk runs the ones it missed instead of skipping them.
    return {
        "enableSched": 1,
        "cron_schedule": cron,
        "realtime_schedule": 0,
        "dispatch.earliest_time": earliest,
        "dispatch.latest_time": "now",
    }


def signal(folder: Path) -> str:
    # The week is for events that arrive late. What is new is decided by `arrived`, inside the search.
    return stanza(folder, scheduled(SIGNAL, "-7d") | {"action.summary_index": 1, "action.summary_index._name": "key_watch"})


def alert(folder: Path) -> str:
    about, _ = read(folder)
    settings = scheduled(about["every"], about["earliest"]) | {
        "counttype": "number of events",
        "relation": "greater than",
        "quantity": 0,
        "alert.track": 1,
        "alert.severity": about["severity"],
        "alert.digest_mode": 0 if "fields" in about["silence"] else 1,
        "alert.suppress": 1,
        "alert.suppress.period": about["silence"]["for"],
    }
    if "fields" in about["silence"]:
        settings["alert.suppress.fields"] = ",".join(about["silence"]["fields"])
    return stanza(folder, settings)


def build() -> str:
    parts = [HEADER, stanza(ROOT / "family", scheduled(FAMILY, "-7d"))]
    parts += [signal(folder) for folder in sorted((ROOT / "signals").iterdir())]
    parts += [alert(folder) for folder in sorted((ROOT / "alerts").iterdir())]
    parts += [stanza(folder, {}) for folder in sorted((ROOT / "reports").iterdir())]
    return "\n".join(parts)


if __name__ == "__main__":
    if "--check" in sys.argv:
        if CONF.read_text("utf-8") != build():
            sys.exit("app/default/savedsearches.conf is not what the folders say. Run scripts/build_app.py.")
    else:
        CONF.write_text(build(), "utf-8", newline="\n")
