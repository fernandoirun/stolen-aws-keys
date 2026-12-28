"""What each search says about each case written next to it, in a real Splunk."""

import re

import pytest
from splunk import search
from written import (
    CASE,
    FAMILY,
    QUIET,
    REPORT,
    ROOT,
    SIGNALS,
    case_is_right,
    family_is_right,
    quiet_is_right,
    report_is_right,
    set_family,
    signal_is_right,
)

pytestmark = pytest.mark.usefixtures("loaded")


@pytest.mark.parametrize("broken", ["| inputlookup no_such_list", "index=aws | lookup no_such_list a", "`no_such_macro`"])
def test_a_broken_search_is_not_taken_for_silence(broken):
    with pytest.raises(RuntimeError):
        search(broken)


def cases_of(*searches):
    return [pytest.param(one, case, id=f"{one.name}: {case['case']}") for one in searches for case in one.cases]


@pytest.mark.parametrize(("one", "case"), cases_of(FAMILY))
def test_who_came_from_whom(one, case):
    right, found = family_is_right(one.spl, case)
    assert right, found


@pytest.mark.parametrize(("one", "case"), cases_of(REPORT))
def test_what_to_switch_off(one, case):
    right, found = report_is_right(one.spl, case)
    assert right, found


def test_it_climbs_eight_steps():
    set_family([[f"key {n}", f"key {n - 1}", "CreateAccessKey", "somebody"] for n in range(1, 9)])
    assert search('| makeresults | eval key="key 8" | `oldest_ancestor` | table root') == [{"root": "key 0"}]


@pytest.mark.parametrize("guide", ["runbook.md", "runbook.es.md"])
def test_the_guide_takes_what_is_ours_off_the_list(guide):
    set_family([[f"{what} NAME", "AKIAWEBPHOTOSEXAMPLE", "changed", "NAME"] for what in ("password of", "role", "key of")])
    search(re.search(r"`(\| inputlookup key_family .+?)`", (ROOT / "docs" / guide).read_text("utf-8"))[1])
    assert {r["born"] for r in search("| inputlookup key_family")} == {"key of NAME", "nobody"}


@pytest.fixture(scope="module")
def known_family():
    set_family(FAMILY.cases[0]["family"])


@pytest.mark.usefixtures("known_family")
@pytest.mark.parametrize(("one", "case"), cases_of(*SIGNALS.values()))
def test_signal(one, case):
    right, found = signal_is_right(one.spl, case)
    assert right, found


@pytest.mark.usefixtures("known_family")
@pytest.mark.parametrize(("one", "case"), cases_of(CASE))
def test_one_case_per_theft(one, case):
    right, found = case_is_right(one.spl, case)
    assert right, found


@pytest.mark.parametrize(("one", "case"), cases_of(QUIET))
def test_logs_went_quiet(one, case):
    right, found = quiet_is_right(one.spl, case)
    assert right, found
