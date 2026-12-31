"""Test isolation shared by every Python test file.

The agent's logger ("siem-agent") is process-global. A test that calls siem_agent.main() adds a console handler bound to that test's captured stderr; pytest closes that stream afterwards, and from then on
every agent log line in a LATER test goes through logging's error path (a printed traceback per record). A test that logs thousands of lines then takes minutes and looks hung (found with
`pytest -o faulthandler_timeout=45`: the stack was logging.handleError under siem_agent._mac_poll). This fixture gives each test the logger's handlers and level as they were before it.
"""
import logging

import pytest


@pytest.fixture(autouse=True)
def _restore_agent_logger():
    lg = logging.getLogger("siem-agent")
    handlers, level, propagate = list(lg.handlers), lg.level, lg.propagate
    yield
    for h in list(lg.handlers):
        if h not in handlers:
            lg.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
    for h in handlers:
        if h not in lg.handlers:
            lg.addHandler(h)
    lg.setLevel(level)
    lg.propagate = propagate
