"""Wordlist-based candidate generation for optional DNS brute forcing."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from .domain import filter_scope, normalize


def load_wordlist(path: str | None = None, limit: int | None = None) -> list[str]:
    """Load labels from ``path`` or the bundled list; skip blanks/comments, dedupe."""
    if path:
        source = Path(path)
        if source.is_dir():
            raise IsADirectoryError(f"Wordlist path is a directory, not a file: '{path}'")
        text = source.read_text(encoding="utf-8", errors="replace")
    else:
        text = resources.files("surfacemap").joinpath("data/subdomains.txt").read_text(encoding="utf-8")
    words: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        word = normalize(line.split("#", 1)[0])
        if not word or word in seen:
            continue
        seen.add(word)
        words.append(word)
        if limit is not None and len(words) >= limit:
            break
    return words


def candidates(root: str, words, excludes=()) -> list[str]:
    """Build in-scope ``word.root`` candidates."""
    return filter_scope((f"{w}.{root}" for w in words), root, excludes)
