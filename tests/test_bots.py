"""A theft in logs that somebody else recorded: Boss of the SOC v3, a competition by Splunk.

In August 2018 an employee of an invented brewery left an access key in a public repository. The
company's logs were recorded and published (github.com/splunk/botsv3, CC0). Here they are looked at hour
by hour, as if they were arriving, with one line added to the register: the key Splunk itself reads the
account with. Start Splunk with the dataset inside: tests/start.sh botsv3_data_set.tgz
"""

import time

import pytest
from splunk import search
from written import CASE, FAMILY, RUN, SIGNALS, family_on_schedule, set_family

LOGS = "index=botsv3 sourcetype=aws:cloudtrail"
HOURS = [f"2018-08-20T{hour:02}" for hour in range(9, 16)]


def in_2018(spl: str) -> str:
    return spl.replace("`cloudtrail`", LOGS).replace("`arrived(10m)`", "").replace("`arrived(60m)`", "")


def write_down_the_log_reader() -> None:
    """The one line of the register this company would have needed: who it is, and the services it reads."""
    line = (
        f"{LOGS} userIdentity.userName=splunk_access | `normalise`"
        ' | stats values(service) AS services by key, who | eval services=mvjoin(services, " ")'
        ' | rename key AS access_key_id, who AS iam_user | eval job="Splunk reads the account with it", fixed_place="no"'
    )
    search(f"{line} | inputlookup append=true key_register | dedup access_key_id | outputlookup key_register", "0")


def look(label: str) -> list[dict]:
    source = f"{RUN} bots {label}"
    # "Something we never use" stays out: nobody has written down what that company uses.
    for one in (one for name, one in SIGNALS.items() if name != "never-used-here"):
        for hour in HOURS:
            search(f'{in_2018(one.spl)} | collect index=key_watch source="{source}"', f"{hour}:00:00Z", f"{hour}:59:59Z")
    time.sleep(5)
    return search(CASE.spl.replace("`signals`", f'`signals` source="{source}"'), "-7d")


@pytest.fixture(scope="module")
def cases() -> dict[str, list[dict]]:
    set_family([])
    family_on_schedule(False)
    # What came from what. The search forgets what is older than ninety days, and this is from 2018.
    family = FAMILY.spl.replace('relative_time(now(), "-90d")', "0")
    assert family != FAMILY.spl
    search(in_2018(family), "0")
    found = {"nothing written down": look("before")}
    write_down_the_log_reader()
    return found | {"one line written down": look("after")}


def test_one_case_and_it_is_the_leaked_key(cases):
    assert [case["who"] for case in cases["one line written down"]] == ["web_admin"]


def test_the_session_that_came_out_of_the_key_is_in_it(cases):
    assert sorted(key[:4] for key in cases["one line written down"][0]["keys"]) == ["AKIA", "ASIA"]


def test_without_that_line_the_log_reader_is_a_case_too(cases):
    assert sorted(case["who"] for case in cases["nothing written down"]) == ["splunk_access", "web_admin"]


def test_why_following_the_key_matters():
    """The leaked key hardly did anything. Almost all of the theft was done with a session it asked for."""
    calls = search(f"{LOGS} userIdentity.userName=web_admin | stats count by userIdentity.accessKeyId | sort count", "0")
    assert [(row["userIdentity.accessKeyId"][:4], int(row["count"])) for row in calls] == [("AKIA", 9), ("ASIA", 637)]
