"""Process exit must stop background work; abandoning it inside OpenSSL can crash."""
from __future__ import annotations

import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from execution_reporter import Cancelled

ROOT = Path(__file__).resolve().parents[1]

# Each starts one worker the way the application does, then falls off the end
# of the program. "stopped" is only printed if exit waited for the worker.
QUERY = """
from background_jobs import BackgroundJobs
BackgroundJobs(lambda completion: None).submit('lookup', work)
"""
OPERATION = """
from feathered_app.operation_runtime import OperationRuntime
runtime = OperationRuntime()
assert runtime.claim('build', 'Building')
runtime.start_worker(lambda: work(runtime.cancel_event))
"""
RELEASE_LOOKUP = """
import queue
from types import SimpleNamespace
from feathered_app.application import discovery
discovery.discover_apt_releases = lambda root, reporter, **_: work(reporter.cancel_event)
profile = SimpleNamespace(key='debian', package_family='deb', release_observed_at=0,
                          archive_discovery_url='https://archive.invalid/debian')
discovery.DiscoveryMixin._auto_refresh_releases(SimpleNamespace(
    _profile=lambda: profile, _busy=lambda: False, events=queue.Queue()))
"""


def _run(work, start):
    script = "import threading, time\nstarted = threading.Event()\n" + work + start + "assert started.wait(10)\n"
    begun = time.monotonic()
    result = subprocess.run([sys.executable, "-c", script], cwd=ROOT, text=True,
                            capture_output=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return result.stdout, time.monotonic() - begun


@pytest.mark.parametrize("start", [QUERY, OPERATION, RELEASE_LOOKUP],
                         ids=["query", "operation", "release-lookup"])
def test_exit_cancels_background_work_and_waits_for_it(start):
    output, _ = _run("""
def work(cancel):
    started.set()
    assert cancel.wait(30)
    time.sleep(0.2)
    print('stopped', flush=True)
""", start)
    assert output.split() == ["stopped"]


def test_exit_does_not_wait_for_a_worker_that_cannot_stop():
    output, seconds = _run("""
def work(cancel):
    started.set()
    time.sleep(40)
    print('stopped', flush=True)
""", QUERY)
    assert not output and seconds < 30


def test_closing_the_window_stops_the_release_lookup_before_its_next_request(monkeypatch):
    from feathered_app.application import discovery
    from feathered_app.application.operations import OperationsMixin

    requested, closed, finished = threading.Event(), threading.Event(), []

    def lookup(_root, reporter, **_options):
        requested.set()
        assert closed.wait(10)
        try:
            reporter.check_cancel()
        except Cancelled:
            finished.append("cancelled")
            raise

    monkeypatch.setattr(discovery, "discover_apt_releases", lookup)
    profile = SimpleNamespace(key="debian", package_family="deb", release_observed_at=0,
                              archive_discovery_url="https://archive.invalid/debian")
    host = SimpleNamespace(_profile=lambda: profile, _busy=lambda: False, events=queue.Queue())
    discovery.DiscoveryMixin._auto_refresh_releases(host)
    assert requested.wait(10)
    OperationsMixin._on_app_destroy(host, SimpleNamespace(widget=host))
    closed.set()
    assert host.events.get(timeout=10) == ("auto_release_finished", "debian")
    assert finished == ["cancelled"]
