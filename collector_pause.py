"""Keep Python's cyclic garbage collector out of large package lists.

Reading one large repository creates over a million small objects that are all
kept and never form reference cycles. The collector cannot free any of them,
yet it rescans everything each time their number grows by a quarter, holding up
every thread for up to a second. In the desktop app that freezes the window; in
the command line it only makes loading and resolving slower.

So collection is off while a repository is read or RPM dependencies are resolved,
which indexes every entry again. What remains is then moved out of the collector's
sight. Switching it off is not enough: the first collection afterwards would rescan
the list and freeze the window just the same.

Hidden objects are still freed by reference counting, which is how a replaced
package list is released. Only a reference cycle that exists at that moment and
dies later stays allocated. Garbage is therefore collected first, so that nothing
already dead is kept, and a failed load hides nothing, because its traceback can
refer to a partial list.
"""
from __future__ import annotations

import gc
from contextlib import contextmanager
from threading import Lock
from typing import Iterator

_lock = Lock()
_holders = 0
_resume = False


@contextmanager
def collector_paused() -> Iterator[None]:
    """Hold collection off until the last of any concurrent loads finishes."""
    global _holders, _resume
    with _lock:
        _holders += 1
        if _holders == 1:
            # Leave a collector that the host process switched off alone.
            _resume = gc.isenabled()
            if _resume:
                gc.collect()
                gc.disable()
    completed = False
    try:
        yield
        completed = True
    finally:
        with _lock:
            _holders -= 1
            if _holders == 0 and _resume:
                if completed:
                    gc.freeze()
                gc.enable()
