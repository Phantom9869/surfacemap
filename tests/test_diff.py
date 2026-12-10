import json

import pytest

from surfacemap import diff


def _report(root="example.com", generated="2026-12-01T10:00:00+05:30", hosts=None):
    return {
        "tool": "surfacemap",
        "root": root,
        "generated_at": generated,
        "hosts": hosts or [],
    }


def _host(name, status="resolved", a=None, cname=None, takeover=None, live=False):
    http = [{"url": f"https://{name}/", "status": 200}] if live else []
    return {
        "name": name, "status": status, "a": a or [], "aaaa": [],
        "cname": cname or [], "takeover": takeover, "http": http,
    }


def test_diff_detects_added_removed_changed_and_new_takeover():
    old = _report(hosts=[
        _host("example.com", a=["1.1.1.1"], live=True),
        _host("www.example.com", a=["1.1.1.1"], live=True),
        _host("gone.example.com", a=["2.2.2.2"]),
        _host("blog.example.com", status="resolved", a=["3.3.3.3"]),
    ])
    new = _report(generated="2026-12-01T22:00:00+05:30", hosts=[
        _host("example.com", a=["9.9.9.9"], live=True),
        _host("www.example.com", a=["1.1.1.1"], live=False),
        _host("api.example.com", a=["4.4.4.4"], live=True),
        _host("blog.example.com", status="no-address", cname=["old.herokuapp.com"],
              takeover="dangling CNAME -> old.herokuapp.com (Heroku): NXDOMAIN"),
    ])
    out = diff.diff_reports(old, new)
    assert [h["name"] for h in out["added"]] == ["api.example.com"]
    assert [h["name"] for h in out["removed"]] == ["gone.example.com"]
    changed = {c["name"]: c["changes"] for c in out["changed"]}
    assert changed["example.com"]["addresses"] == {"from": ["1.1.1.1"], "to": ["9.9.9.9"]}
    assert changed["www.example.com"]["live_http"] == {"from": True, "to": False}
    assert changed["blog.example.com"]["takeover"]["to"]
    assert changed["blog.example.com"]["dns_status"]["to"] == "no-address"
    assert out["summary"] == {"added": 1, "removed": 1, "changed": 3, "new_takeovers": 1}
    text = diff.render_diff(out)
    assert "1 added, 1 removed, 3 changed, 1 new takeover candidate(s)" in text
    assert "+ api.example.com" in text and "- gone.example.com" in text
    assert "~ blog.example.com" in text and "~ example.com" in text


def test_identical_reports_have_empty_diff():
    r = _report(hosts=[_host("example.com", a=["1.1.1.1"], live=True)])
    out = diff.diff_reports(r, r)
    assert out["summary"] == {"added": 0, "removed": 0, "changed": 0, "new_takeovers": 0}
    assert "0 added, 0 removed, 0 changed, 0 new takeover candidate(s)" in diff.render_diff(out)


def test_load_report_errors(tmp_path):
    missing = tmp_path / "nope.json"
    with pytest.raises(diff.DiffError, match="cannot read"):
        diff.load_report(str(missing))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(diff.DiffError, match="invalid JSON"):
        diff.load_report(str(bad))
    empty = tmp_path / "empty.json"
    empty.write_text("[]")
    with pytest.raises(diff.DiffError, match="not a surfacemap"):
        diff.load_report(str(empty))


def test_load_report_roundtrip(tmp_path):
    p = tmp_path / "r.json"
    payload = _report(hosts=[_host("example.com", a=["1.1.1.1"])])
    p.write_text(json.dumps(payload))
    assert diff.load_report(str(p))["root"] == "example.com"


@pytest.mark.parametrize("bad, message", [
    (["a.example.com"], r"hosts\[0\] is a string, expected an object"),
    ([None], r"hosts\[0\] is null, expected an object"),
    ([{"name": ["a.example.com"]}], r"hosts\[0\]\.name is a list, expected a string"),
    ([{"name": 5}], r"hosts\[0\]\.name is a number, expected a string"),
    ([{"name": "a.example.com", "a": {"v4": "1.2.3.4"}}], r"hosts\[0\]\.a is an object"),
    ([{"name": "a.example.com", "aaaa": ["::1", 7]}], r"hosts\[0\]\.aaaa\[1\] is a number"),
    ([{"name": "a.example.com", "http": "abc"}], r"hosts\[0\]\.http\[0\] is a string, expected an object"),
    ([{"name": "a.example.com", "http": ["abc"]}], r"hosts\[0\]\.http\[0\] is a string, expected an object"),
    ({"a.example.com": {}}, r"hosts is an object, expected a list"),
])
def test_diff_reports_rejects_malformed_hosts(bad, message):
    with pytest.raises(diff.DiffError, match=message):
        diff.diff_reports(_report(), _report(hosts=bad))
    with pytest.raises(diff.DiffError, match=message):
        diff.diff_reports(_report(hosts=bad), _report())


def test_load_report_names_file_for_malformed_hosts(tmp_path):
    p = tmp_path / "scan.json"
    p.write_text(json.dumps({"hosts": ["a.example.com"]}))
    with pytest.raises(diff.DiffError, match=r"scan\.json: hosts\[0\] is a string"):
        diff.load_report(str(p))


def test_string_address_and_cname_are_single_values_not_characters():
    new = _report(hosts=[{"name": "a.example.com", "status": "resolved",
                          "a": "1.2.3.4", "aaaa": "::1", "cname": "x.example.net"}])
    out = diff.diff_reports(_report(), new)
    added = out["added"][0]
    assert added["addresses"] == ["1.2.3.4", "::1"]
    assert added["cname"] == ["x.example.net"]

    # The same host written with lists must compare equal, not "changed".
    listed = _report(hosts=[_host("a.example.com", a=["1.2.3.4"], cname=["x.example.net"])
                            | {"aaaa": ["::1"]}])
    assert diff.diff_reports(listed, new)["summary"]["changed"] == 0


def test_hosts_without_a_name_are_still_skipped():
    out = diff.diff_reports(_report(), _report(hosts=[{}, {"name": None}]))
    assert out["summary"]["added"] == 0
