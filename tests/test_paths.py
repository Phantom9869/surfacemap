from unittest import mock

import requests

from surfacemap import paths
from surfacemap.paths import classify, env_keys


def test_classify_git_head_ref_and_sha():
    hit = classify("/.git/HEAD", 200, "ref: refs/heads/main\n")
    assert hit["interesting"] and hit["reason"] == "exposed Git HEAD"
    assert hit["snippet"].startswith("ref:")
    sha = classify("/.git/HEAD", 200, "a" * 40 + "\n")
    assert sha["interesting"]
    miss = classify("/.git/HEAD", 200, "<!doctype html><title>404</title>")
    assert not miss["interesting"]
    assert not classify("/.git/HEAD", 404, "ref: refs/heads/main")["interesting"]


def test_classify_env_reports_keys_not_values():
    body = "SECRET_KEY=super-secret-value\nDB_PASSWORD=hunter2\n# comment\nNOTHING\n"
    hit = classify("/.env", 200, body, "text/plain")
    assert hit["interesting"] and hit["reason"] == "exposed .env file"
    assert "keys: SECRET_KEY, DB_PASSWORD" in hit["snippet"]
    assert "super-secret-value" not in str(hit) and "hunter2" not in str(hit)


def test_classify_env_ignores_html_soft_404():
    html = "<!doctype html><html><body>HOME</body></html>"
    hit = classify("/.env", 200, html, "text/html")
    assert not hit["interesting"]


def test_classify_robots_and_security_txt_are_informational():
    robots = classify("/robots.txt", 200, "User-agent: *\nDisallow: /admin\n")
    assert not robots["interesting"] and robots["reason"] == "robots.txt present"
    sec = classify("/.well-known/security.txt", 200, "Contact: mailto:sec@example.com\n")
    assert not sec["interesting"] and sec["reason"] == "security.txt present"
    assert not classify("/robots.txt", 200, "<html>nope</html>", "text/html")["reason"]


def test_env_keys_skips_junk():
    assert env_keys("export FOO=bar\nBAD KEY=x\n_OK=1\n") == ["FOO", "_OK"]


def test_check_paths_does_not_follow_redirects_and_caps_requests():
    sess = mock.MagicMock()
    env_resp = mock.Mock(status_code=200, headers={"Content-Type": "text/plain"}, encoding="utf-8")
    env_resp.iter_content.return_value = [b"SECRET_KEY=please-do-not-record-this\n"]
    redir = mock.Mock(status_code=302, headers={"Location": "/", "Content-Type": "text/html"}, encoding="utf-8")
    redir.iter_content.return_value = [b""]
    missing = mock.Mock(status_code=404, headers={}, encoding="utf-8")
    missing.iter_content.return_value = [b"nope"]
    sess.get.side_effect = [env_resp, redir, missing, missing, missing]
    # Use a short path list via the call
    out = paths.check_paths("https://app.example.com/", sess,
                            paths=("/.env", "/.git/HEAD", "/robots.txt"))
    assert sess.get.call_count == 3
    assert sess.get.call_args_list[0].kwargs["allow_redirects"] is False
    assert out[0]["interesting"] and "SECRET_KEY" in out[0]["snippet"]
    assert "please-do-not-record-this" not in str(out)
    assert out[1]["status"] == 302 and not out[1]["interesting"]


def test_check_paths_records_network_errors():
    sess = mock.MagicMock()
    sess.get.side_effect = requests.Timeout()
    out = paths.check_paths("https://app.example.com/", sess, paths=("/.env",))
    assert out == [classify("/.env", None, error="Timeout")]


def test_check_many_uses_session_factory():
    def factory():
        s = mock.MagicMock()
        s.__enter__.return_value = s
        resp = mock.Mock(status_code=404, headers={}, encoding="utf-8")
        resp.iter_content.return_value = [b""]
        s.get.return_value = resp
        return s

    out = paths.check_many({"a.example.com": "https://a.example.com/"},
                           workers=1, session_factory=factory, paths=("/robots.txt",))
    assert out["a.example.com"][0]["status"] == 404
    assert paths.check_many({}) == {}
