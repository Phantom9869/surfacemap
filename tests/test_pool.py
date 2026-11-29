import threading

import pytest

from surfacemap.pool import map_threads


def test_map_threads_preserves_order():
    assert map_threads(lambda x: x * 2, [3, 1, 2], workers=3) == [6, 2, 4]
    assert map_threads(lambda x: x, [], workers=3) == []


def test_map_threads_ctrl_c_cancels_queued_work():
    started = []
    release = threading.Event()

    def work(x):
        started.append(x)
        if x == 0:
            raise KeyboardInterrupt
        release.wait(2)
        return x

    with pytest.raises(KeyboardInterrupt):
        map_threads(work, range(50), workers=2)
    release.set()
    assert len(started) < 50
