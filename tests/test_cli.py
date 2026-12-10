import json

import pytest

from surfacemap import cli, scan
from surfacemap.report import build_report
from surfacemap.resolve import HostRecord


def fake_run(opts, log):
    fake_run.opts = opts
    log("working")
    rec = HostRecord(name=opts.root, a=["93.184.215.14"], status="resolved", sources=["input"])
    return build_report(opts.root, [rec], {})


def test_help_mentions_authorization(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0
    assert "authorized" in capsys.readouterr().out


def test_version(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "surfacemap 0.2.0" in capsys.readouterr().out


@pytest.mark.parametrize(
    "bad",
    ["not a domain", "localhost", "1.2.3.4", "bad-.com", "a..b.com", "https://example.com:65536/"],
)
def test_invalid_domain_clear_error(bad, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main([bad], run=fake_run)
    assert e.value.code == 2
    assert "invalid domain" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["-c", "0"], ["-r", "-1"], ["-t", "0"], ["-c", "x"], ["-r", "nan"]])
def test_bad_numbers_rejected(args):
    with pytest.raises(SystemExit) as e:
        cli.main(["example.com", *args], run=fake_run)
    assert e.value.code == 2


def test_options_passed_through(capsys):
    rc = cli.main(["HTTPS://Example.COM/", "-b", "--wordlist-limit", "20", "-x", "dev.example.com",
                   "-c", "4", "-r", "2.5", "-t", "3", "--no-probe", "--nameserver", "1.1.1.1"],
                  run=fake_run)
    assert rc == 0
    o = fake_run.opts
    assert (o.root, o.brute, o.wordlist_limit, o.excludes, o.workers, o.rate, o.timeout, o.probe,
            o.nameservers, o.use_hackertarget, o.use_otx, o.check_paths) == (
        "example.com", True, 20, ["dev.example.com"], 4, 2.5, 3.0, False, ["1.1.1.1"], True, True, False)
    captured = capsys.readouterr()
    assert "example.com" in captured.out and "[surfacemap] working" in captured.err


def test_quiet_and_json_stdout(capsys):
    assert cli.main(["example.com", "-q", "-j", "-"], run=fake_run) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["root"] == "example.com"
    assert captured.err == ""


def test_writes_json_and_html(tmp_path, capsys):
    j, h = tmp_path / "r.json", tmp_path / "r.html"
    assert cli.main(["example.com", "-q", "--no-table", "-j", str(j), "-o", str(h)], run=fake_run) == 0
    assert json.loads(j.read_text())["summary"]["subdomains"] == 1
    assert "<!DOCTYPE html>" in h.read_text()
    assert capsys.readouterr().out == ""


def test_output_to_directory_is_error(tmp_path, capsys):
    assert cli.main(["example.com", "-q", "-o", str(tmp_path)], run=fake_run) == 1
    assert "is a directory" in capsys.readouterr().err


def test_ctrl_c_exits_130(capsys):
    def interrupted(opts, log):
        raise KeyboardInterrupt
    assert cli.main(["example.com"], run=interrupted) == 130
    assert "interrupted" in capsys.readouterr().err


def test_scan_error_exits_1(capsys):
    def failing(opts, log):
        raise scan.ScanError("crt.sh HTTP 503")
    assert cli.main(["example.com", "-q"], run=failing) == 1
    assert "crt.sh HTTP 503" in capsys.readouterr().err


def test_no_sources_without_brute_note(capsys):
    cli.main(["example.com", "--no-ct", "--no-hackertarget", "--no-otx", "-q"], run=fake_run)
    assert "only the root domain itself is checked" in capsys.readouterr().err


def test_no_ct_alone_does_not_warn_about_empty_enum(capsys):
    cli.main(["example.com", "--no-ct", "-q"], run=fake_run)
    assert "only the root domain" not in capsys.readouterr().err


def test_passive_source_flags(capsys):
    assert cli.main(["example.com", "--no-hackertarget", "--no-otx", "-q", "--no-table"],
                    run=fake_run) == 0
    assert fake_run.opts.use_hackertarget is False
    assert fake_run.opts.use_otx is False
    assert fake_run.opts.use_ct is True


def test_paths_flag_enables_checks():
    assert cli.main(["example.com", "--paths", "-q", "--no-table"], run=fake_run) == 0
    assert fake_run.opts.check_paths is True


def test_writes_csv(tmp_path, capsys):
    c = tmp_path / "r.csv"
    assert cli.main(["example.com", "-q", "--no-table", "--csv", str(c)], run=fake_run) == 0
    text = c.read_text()
    assert text.startswith("root,host,") and "example.com" in text
    assert capsys.readouterr().out == ""


def test_csv_stdout(capsys):
    assert cli.main(["example.com", "-q", "--csv", "-"], run=fake_run) == 0
    out = capsys.readouterr().out
    assert out.startswith("root,host,")
    assert "example.com" in out


def _mini_report(hosts):
    return {"tool": "surfacemap", "root": "example.com", "generated_at": "2026-12-01T10:00:00+05:30",
            "hosts": hosts}


def test_diff_subcommand(tmp_path, capsys):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps(_mini_report([
        {"name": "example.com", "status": "resolved", "a": ["1.1.1.1"], "aaaa": [], "cname": [], "http": []},
        {"name": "gone.example.com", "status": "resolved", "a": ["2.2.2.2"], "aaaa": [], "cname": [], "http": []},
    ])))
    new.write_text(json.dumps(_mini_report([
        {"name": "example.com", "status": "resolved", "a": ["9.9.9.9"], "aaaa": [], "cname": [], "http": []},
        {"name": "api.example.com", "status": "resolved", "a": ["3.3.3.3"], "aaaa": [], "cname": [], "http": []},
    ])))
    out_json = tmp_path / "diff.json"
    assert cli.main(["diff", str(old), str(new), "-j", str(out_json)]) == 0
    captured = capsys.readouterr()
    assert "1 added, 1 removed, 1 changed" in captured.out
    assert "+ api.example.com" in captured.out and "- gone.example.com" in captured.out
    data = json.loads(out_json.read_text())
    assert data["action"] == "diff" and data["summary"]["added"] == 1


@pytest.mark.parametrize("hosts, message", [
    (["a.example.com"], "hosts[0] is a string, expected an object"),
    ([{"name": ["a.example.com"]}], "hosts[0].name is a list, expected a string"),
])
def test_diff_malformed_hosts_is_a_clean_error(tmp_path, capsys, hosts, message):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps(_mini_report([])))
    new.write_text(json.dumps(_mini_report(hosts)))
    assert cli.main(["diff", str(old), str(new)]) == 1
    err = capsys.readouterr().err
    assert f"surfacemap: error: {new}: {message}" in err
    assert "Traceback" not in err


def test_diff_missing_file(tmp_path, capsys):
    assert cli.main(["diff", str(tmp_path / "missing.json"), str(tmp_path / "also.json")]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_limit_flag():
    assert cli.main(["example.com", "--limit", "25", "-q", "--no-table"], run=fake_run) == 0
    assert fake_run.opts.limit == 25
