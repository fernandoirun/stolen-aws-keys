from concurrent.futures import ThreadPoolExecutor

import pytest
from written import CASE, FAMILY, QUIET, REPORT, SIGNALS, family_on_schedule


@pytest.fixture(scope="session")
def loaded() -> None:
    """Everything at once, because Splunk takes a moment before new events can be searched."""
    family_on_schedule(False)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda one: one.load(), [*SIGNALS.values(), FAMILY, CASE, QUIET, REPORT]))
