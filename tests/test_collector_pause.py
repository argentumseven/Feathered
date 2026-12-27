"""Large package lists must not stall the window or stay in memory.

The collector rescanned over a million live package objects again and again
while a repository was read, holding every thread for up to a second a time.
"""
from __future__ import annotations

import gc
import threading
import weakref

import pytest

import apt_core
import arch_core
import core
from collector_pause import collector_paused


@pytest.fixture(autouse=True)
def _restore_collector():
    gc.enable()
    yield
    gc.enable()
    gc.unfreeze()


def _collections(work):
    seen = []

    def record(phase, info):
        if phase == "stop":
            seen.append(info["generation"])

    gc.callbacks.append(record)
    try:
        return work(), seen
    finally:
        gc.callbacks.remove(record)


def test_nothing_is_collected_while_a_list_is_read_or_right_after():
    with collector_paused():
        rows, during = _collections(lambda: [(index, [index]) for index in range(60_000)])
    before = gc.get_freeze_count()
    assert during == []
    assert gc.isenabled()
    # Hidden, so the next collection does not walk all of it either.
    assert before >= 60_000 and len(rows) == 60_000


def test_a_replaced_list_is_released():
    class Row:
        pass

    with collector_paused():
        rows = [Row() for _ in range(1_000)]
    probe = weakref.ref(rows[0])
    rows = None
    assert probe() is None, "hiding objects from the collector must not keep them alive"


def test_repeated_loads_do_not_accumulate():
    def load():
        with collector_paused():
            return [(index, [index]) for index in range(5_000)]

    load()
    first = gc.get_freeze_count()
    for _ in range(20):
        load()
    assert gc.get_freeze_count() - first < 5_000


def test_garbage_from_before_a_load_is_not_kept():
    class Node:
        pass

    node = Node()
    node.self = node
    probe = weakref.ref(node)
    gc.disable()  # an unlucky moment: dead, but not collected yet
    del node
    gc.enable()
    with collector_paused():
        pass
    assert probe() is None


def test_a_failed_load_hides_nothing_and_restores_collection():
    gc.collect()  # Python 3.12 hides its own immortal objects during this
    before = gc.get_freeze_count()
    with pytest.raises(ValueError):
        with collector_paused():
            raise ValueError("unreadable index")
    assert gc.isenabled() and gc.get_freeze_count() == before


def test_concurrent_loads_resume_collection_once_the_last_one_ends():
    inside, release = threading.Event(), threading.Event()

    def slow():
        with collector_paused():
            inside.set()
            release.wait(10)

    worker = threading.Thread(target=slow)
    worker.start()
    try:
        assert inside.wait(10)
        with collector_paused():
            pass
        assert not gc.isenabled(), "the other load is still running"
    finally:
        release.set()
        worker.join(10)
    assert gc.isenabled()


def test_a_collector_the_host_switched_off_stays_off():
    gc.disable()
    with collector_paused():
        pass
    assert not gc.isenabled()


@pytest.mark.parametrize("backend", [core, apt_core, arch_core])
def test_every_package_family_loads_without_collection(backend, monkeypatch):
    states = []

    def load_once(*_args, **_kwargs):
        states.append(gc.isenabled())
        return []

    monkeypatch.setattr(backend, "_load_repository_once", load_once)
    repo = core.RepoSpec("Local", "https://example.invalid/", verification_strategy="skip-provenance")
    assert backend.load_repository(repo, {"x86_64"}, core.Reporter()) == []
    assert states == [False] and gc.isenabled()
