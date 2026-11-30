"""Offline tests for local and remote OpenAPI document summaries."""

import io
import json
import sys
from urllib.error import HTTPError, URLError

import pytest

from api_coverage import run


def test_summary_local_file(tmp_path, monkeypatch, capsys):
    """Read a relative file and report its absolute source and defined methods."""
    document = tmp_path / "swagger.json"
    document.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "info": {"title": "Harvester APIs"},
                "paths": {"/example": {"get": {}, "parameters": []}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run.py", "swagger.json"])

    run.main()

    output = capsys.readouterr().out
    assert f"Source: {document.resolve()}" in output
    assert "OpenAPI: 3.0.0" in output
    assert "Description: (not provided)" in output
    assert "/example: GET" in output


def test_summary_default_file(monkeypatch, capsys, tmp_path):
    """The default file is relative to the script, not the working directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run.py"])

    run.main()

    output = capsys.readouterr().out
    assert (
        f"Source: {run.Path(run.__file__).with_name('swagger.json').resolve()}"
        in output
    )
    assert "Title: Harvester APIs" in output


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_summary_url(monkeypatch, capsys, scheme):
    """Fetch the original URL with a timeout and display a sanitized source."""
    url = f"{scheme}://user:secret@example.test/swagger.json?token=private#fragment-secret"
    calls = []

    def fake_urlopen(source, timeout):
        calls.append((source, timeout))
        return io.BytesIO(b'{"openapi": "3.0.0", "info": {"title": "Remote APIs"}}')

    monkeypatch.setattr(run, "urlopen", fake_urlopen)
    monkeypatch.setattr(sys, "argv", ["run.py", url])

    run.main()

    output = capsys.readouterr().out
    assert calls == [(url, run.URL_TIMEOUT)]
    assert "Title: Remote APIs" in output
    assert f"Source: {scheme}://[REDACTED]@example.test/swagger.json" in output
    assert "token=[REDACTED]" in output
    for secret in ("user", "secret", "private", "fragment-secret"):
        assert secret not in output


@pytest.mark.parametrize(
    "error, expected",
    [
        (
            HTTPError("https://example.test/?token=private", 403, "private", {}, None),
            "HTTP 403",
        ),
        (URLError("private"), "URLError"),
        (TimeoutError("private"), "TimeoutError"),
    ],
)
def test_summary_failure_url(monkeypatch, capsys, error, expected):
    """Network failures exit cleanly without exposing exception secrets."""

    def fake_urlopen(source, timeout):
        raise error

    monkeypatch.setattr(run, "urlopen", fake_urlopen)
    monkeypatch.setattr(sys, "argv", ["run.py", "https://example.test/swagger.json"])

    with pytest.raises(SystemExit) as exc:
        run.main()

    assert exc.value.code == 2
    output = capsys.readouterr().err
    assert expected in output
    assert "private" not in output


def test_summary_invalid_json_url(monkeypatch, capsys):
    """Reject non-JSON remote content without echoing its body."""
    monkeypatch.setattr(run, "urlopen", lambda *a, **kw: io.BytesIO(b"private"))
    monkeypatch.setattr(sys, "argv", ["run.py", "https://example.test/swagger.json"])

    with pytest.raises(SystemExit) as exc:
        run.main()

    assert exc.value.code == 2
    output = capsys.readouterr().err
    assert "JSONDecodeError" in output
    assert "private" not in output


def test_summary_missing_file(monkeypatch, capsys, tmp_path):
    """Report a missing local file as a command-line error."""
    monkeypatch.setattr(sys, "argv", ["run.py", str(tmp_path / "missing.json")])

    with pytest.raises(SystemExit) as exc:
        run.main()

    assert exc.value.code == 2
    assert "FileNotFoundError" in capsys.readouterr().err
