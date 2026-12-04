import pytest
from surfacemap.brute import candidates, load_wordlist


def test_bundled_wordlist_is_modest_and_clean():
    words = load_wordlist()
    assert 50 <= len(words) <= 500
    assert "www" in words and "api" in words
    assert len(words) == len(set(words))
    assert not any(w.startswith("#") for w in words)


def test_custom_wordlist_skips_comments_blanks_and_dupes(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("# header\nWWW\n\nwww\napi # inline\nbad_label\n")
    assert load_wordlist(str(p)) == ["www", "api", "bad_label"]


def test_wordlist_limit():
    assert len(load_wordlist(limit=5)) == 5


def test_candidates_are_scoped_and_valid():
    out = candidates("example.com", ["www", "api", "bad_label", "dev"], excludes=["dev.example.com"])
    assert out == ["api.example.com", "www.example.com"]


def test_wordlist_rejects_a_directory(tmp_path):
    with pytest.raises(IsADirectoryError, match="directory, not a file"):
        load_wordlist(str(tmp_path))
