"""Thread pool helper that stops promptly on Ctrl-C."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor


def map_threads(func, items, workers: int) -> list:
    """Like ``list(pool.map(func, items))`` but cancels queued work on Ctrl-C
    instead of waiting for every pending job to finish."""
    items = list(items)
    if not items:
        return []
    pool = ThreadPoolExecutor(max_workers=max(1, min(workers, len(items))))
    try:
        results = list(pool.map(func, items))
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
    return results
