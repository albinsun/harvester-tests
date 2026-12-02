"""Offline tests for OpenAPI parsing, resource statistics and Sunburst exports."""

import io
import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from api_coverage import operation_scan, run
from api_coverage.operation_scan import Evidence, ScanResult, Site


@pytest.fixture
def openapi_spec():
    """A small valid document with collection and item operations."""
    return {
        "openapi": "3.0.0",
        "info": {"title": "Test APIs", "version": "document-v2"},
        "paths": {
            "/api/v1/widgets": {
                "get": {"summary": "List widgets", "operationId": "list"},
                "post": {},
                "parameters": [],
            },
            "/api/v1/widgets/{name}": {"get": {}, "put": {}, "delete": {}, "patch": {}},
        },
    }


def test_summary_local_file(tmp_path, monkeypatch, capsys):
    """Read a relative file and export the chart with compact statistics.

    Steps: Run the CLI from a temporary directory with a relative input.
    Expected Result: Absolute Source, ordered progress, resource totals and HTML.
    """
    document = tmp_path / "swagger.json"
    document.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "info": {"title": "Harvester APIs"},
                "paths": {"/api/v1/widgets": {"get": {}, "parameters": []}},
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
    assert "Unique resources: 1" in output
    assert "Resource nodes: 1" in output
    assert "/api/v1/widgets" not in output
    assert "Operations" not in output and "Paths" not in output
    assert [line.split(":")[0] for line in output.splitlines()[:4]] == [
        "Reading file",
        "Parsing",
        "Plotting",
        "Plotted",
    ]
    assert (tmp_path / "api_sunburst.html").is_file()


def test_summary_default_file(monkeypatch, capsys, tmp_path):
    """The default file is relative to the script, not the working directory.

    Steps: Invoke the CLI without an input from a temporary directory.
    Expected Result: The bundled document is read and output remains in that directory.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run.py"])

    run.main()

    output = capsys.readouterr().out
    assert (
        f"Source: {run.Path(run.__file__).with_name('swagger.json').resolve()}"
        in output
    )
    assert "Title: Harvester APIs" in output
    assert "Unique resources: 14" in output
    assert "Resource nodes: 27" in output


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_summary_url(monkeypatch, capsys, scheme, tmp_path, openapi_spec):
    """Fetch the original URL with a timeout and display a sanitized source.

    Steps: Mock the URL response and invoke the CLI with credential-bearing input.
    Expected Result: The fetch retains credentials; stdout and HTML redact Source.
    """
    url = (
        f"{scheme}://user:secret@example.test/swagger.json"
        "?token=sensitive-query-token#fragment-secret"
    )
    calls = []
    openapi_spec["info"]["title"] = "Remote APIs"
    monkeypatch.chdir(tmp_path)

    def fake_urlopen(source, timeout):
        calls.append((source, timeout))
        return io.BytesIO(json.dumps(openapi_spec).encode("utf-8"))

    monkeypatch.setattr(run, "urlopen", fake_urlopen)
    monkeypatch.setattr(sys, "argv", ["run.py", url])

    run.main()

    output = capsys.readouterr().out
    assert calls == [(url, run.URL_TIMEOUT)]
    assert "Title: Remote APIs" in output
    assert f"Source: {scheme}://[REDACTED]@example.test/swagger.json" in output
    assert "token=[REDACTED]" in output
    html = (tmp_path / "api_sunburst.html").read_text(encoding="utf-8")
    for secret in ("user", "secret", "sensitive-query-token", "fragment-secret"):
        assert secret not in output
    for secret in ("user:secret", "sensitive-query-token", "fragment-secret"):
        assert secret not in html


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
    """Network failures exit cleanly without exposing exception secrets.

    Steps: Make the URL reader raise each expected transport exception.
    Expected Result: Exit status 2 and sanitized error information.
    """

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
    """Reject non-JSON remote content without echoing its body.

    Steps: Supply a mocked non-JSON URL response.
    Expected Result: Exit status 2 reports JSONDecodeError without the response body.
    """
    monkeypatch.setattr(run, "urlopen", lambda *a, **kw: io.BytesIO(b"private"))
    monkeypatch.setattr(sys, "argv", ["run.py", "https://example.test/swagger.json"])

    with pytest.raises(SystemExit) as exc:
        run.main()

    assert exc.value.code == 2
    output = capsys.readouterr().err
    assert "JSONDecodeError" in output
    assert "private" not in output


def test_summary_missing_file(monkeypatch, capsys, tmp_path):
    """Report a missing local file as a command-line error.

    Steps: Invoke the CLI with a nonexistent temporary input.
    Expected Result: Exit status 2 reports FileNotFoundError.
    """
    monkeypatch.setattr(sys, "argv", ["run.py", str(tmp_path / "missing.json")])

    with pytest.raises(SystemExit) as exc:
        run.main()

    assert exc.value.code == 2
    assert "FileNotFoundError" in capsys.readouterr().err


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/api/v1/namespaces", ("/api", "_", "v1", "_", "namespaces", "_")),
        ("/api/v1/namespaces/{name}", ("/api", "_", "v1", "_", "namespaces", "{name}")),
        (
            "/api/v1/namespaces/{namespace}/widgets",
            ("/api", "_", "v1", "{namespace}", "widgets", "_"),
        ),
        (
            "/api/v1/namespaces/{namespace}/widgets/{name}",
            ("/api", "_", "v1", "{namespace}", "widgets", "{name}"),
        ),
        (
            "/api/v1/persistentvolumeclaims",
            ("/api", "_", "v1", "_", "persistentvolumeclaims", "_"),
        ),
        (
            "/apis/network.harvesterhci.io/v1beta1/clusternetworks",
            (
                "/apis",
                "network.harvesterhci.io",
                "v1beta1",
                "_",
                "clusternetworks",
                "_",
            ),
        ),
    ],
)
def test_parse_path_standard_templates(path, expected):
    """Namespaces can be a resource, and no segment does not imply resource scope.

    Steps: Parse each supported core, grouped and namespace-resource URL template.
    Expected Result: All six route labels preserve namespace and selector presence.
    """
    assert run.parse_path(path) == expected


@pytest.mark.parametrize(
    "path",
    [
        "/example",
        "/api/v1",
        "api/v1/widgets",
        "/api//v1/widgets",
        "/api/v1/widgets/",
        "/api/bad/widgets",
        "/api/v1/widgets/{name}/status",
        "/api/v1/namespaces/{name}/status",
        "/api/v1/widgets/status",
        "/api/v1/widgets/_",
        "/apis/bad_group/v1/widgets",
    ],
)
def test_parse_path_unsupported_templates(path):
    """Unsupported paths stop processing rather than being truncated.

    Steps: Parse unsupported prefixes, versions, shapes and literal selectors.
    Expected Result: Every unsupported template raises DocumentError.
    """
    with pytest.raises(run.DocumentError):
        run.parse_path(path)


@pytest.mark.parametrize(
    "spec",
    [
        [],
        {},
        {"openapi": "2.0", "paths": {}},
        {"openapi": "3.1.0", "paths": {}},
        {"openapi": "3.0.0", "paths": {}},
        {"openapi": "3.0.0", "info": [], "paths": {"/api/v1/widgets": {"get": {}}}},
        {
            "openapi": "3.0.0",
            "paths": {"/api/v1/widgets": {"$ref": "#/components/path"}},
        },
        {"openapi": "3.0.0", "paths": {"/api/v1/widgets": {"parameters": []}}},
        {"openapi": "3.0.0", "paths": {"/api/v1/widgets": {"get": []}}},
        {"openapi": "3.0.0", "paths": {"/api/v1/widgets": {"get": {"summary": 3}}}},
    ],
)
def test_extract_operations_invalid_documents(spec):
    """Malformed or unsupported documents cannot produce a partial chart.

    Steps: Extract operations from each invalid document or field structure.
    Expected Result: DocumentError is raised instead of returning partial records.
    """
    with pytest.raises(run.DocumentError):
        run.extract_operations(spec)


def test_extract_operations_method_whitelist(openapi_spec):
    """Path metadata are not operations; standard uncommon methods are retained.

    Steps: Add metadata plus HEAD, OPTIONS and TRACE to a valid document and extract.
    Expected Result: Exactly the eight HTTP method types appear in seven-layer records.
    """
    item = openapi_spec["paths"]["/api/v1/widgets"]
    item.update(
        {
            "summary": "metadata",
            "description": "metadata",
            "head": {},
            "options": {},
            "trace": {},
        }
    )
    operations = run.extract_operations(openapi_spec)
    assert len(operations) == 9
    assert {op.method for op in operations} == set(
        m.upper() for m in run.OPENAPI_HTTP_METHODS
    )
    assert all(len(op.layers) == 7 for op in operations)


def test_summarize_resources_unique_names(openapi_spec):
    """Versions, scope segments, item paths and methods do not duplicate resources.

    Steps: Add alternate versions, namespace paths and another group for widgets.
    Expected Result: One resource per group and two total, with sorted API versions.
    """
    openapi_spec["paths"].update(
        {
            "/api/v2/widgets": {"get": {}},
            "/api/v1/namespaces/{namespace}/widgets": {"get": {}},
            "/apis/example.io/v1/widgets": {"get": {}},
        }
    )
    stats = run.summarize_resources(run.extract_operations(openapi_spec))
    assert stats == [
        {
            "prefix": "/api",
            "group": "_",
            "versions": ["v1", "v2"],
            "resources": 1,
            "resource_nodes": 3,
        },
        {
            "prefix": "/apis",
            "group": "example.io",
            "versions": ["v1"],
            "resources": 1,
            "resource_nodes": 1,
        },
    ]
    assert sum(row["resources"] for row in stats) == 2
    assert sum(row["resource_nodes"] for row in stats) == 4


def test_build_figure_weights_colors_and_ids(openapi_spec):
    """Real Plotly data preserve all layers, unique IDs, group colors and leaf weights.

    Steps: Build the figure and inspect node identities, parents, values and hover data.
    Expected Result: Leaf weights are one, branches sum children and colors follow groups.
    """
    openapi_spec["paths"]["/apis/example.io/v1/widgets"] = {"get": {}}
    operations = run.extract_operations(openapi_spec)
    trace = run.build_figure(operations).data[0]
    nodes = {
        tuple(json.loads(key)): (value, color, hover)
        for key, value, color, hover in zip(
            trace.ids, trace.values, trace.marker.colors, trace.hovertext
        )
    }
    assert len(nodes) == len(trace.ids)
    assert trace.branchvalues == "total" and trace.maxdepth == -1
    assert nodes[()][0] == len(operations)
    for key, parent in zip(trace.ids, trace.parents):
        parts = json.loads(key)
        assert parent == (json.dumps(parts[:-1]) if parts else "")
    for key, (value, _, _) in nodes.items():
        if len(key) == 7:
            assert value == 1
        else:
            assert value == sum(
                v[0]
                for k, v in nodes.items()
                if len(k) == len(key) + 1 and k[:-1] == key
            )
    for group in (op.parts[:2] for op in operations):
        assert len({v[1] for k, v in nodes.items() if k[:2] == group}) == 1
    assert nodes[("/api", "_")][1] != nodes[("/apis", "example.io")][1]
    assert any(
        "List widgets" in node[2] and "Operation ID: list" in node[2]
        for node in nodes.values()
    )


@pytest.fixture
def widget_coverage(openapi_spec):
    """Two source call sites match the same operation."""
    source = "harvester_e2e_tests/test_widgets.py"
    evidence = {
        Evidence(f"{source}::test_widgets", "call", (Site(source, n),)) for n in (2, 3)
    }
    return ScanResult(
        matched={("GET", "/api/v1/widgets"): evidence},
        outside={},
        unresolved={},
        scan_diagnostics={},
        source_digest="",
        test_count=1,
        total=len(run.extract_operations(openapi_spec)),
    )


@pytest.mark.parametrize("has_matches", [True, False])
def test_build_figure_coverage_color_for_matches(
    openapi_spec, widget_coverage, has_matches
):
    """Coverage changes only the colors of the matched HTTP method leaves.

    Steps: Compare figures with and without static coverage, including zero matches.
    Expected Result: Only matched leaves turn yellow; multiple calls count once.
    """
    if not has_matches:
        widget_coverage.matched.clear()
    operations = run.extract_operations(openapi_spec)
    plain = run.build_figure(operations).data[0]
    scanned = run.build_figure(operations, widget_coverage).data[0]
    for field in ("ids", "parents", "values"):
        assert scanned[field] == plain[field]
    matched = next(
        op.layers
        for op in operations
        if (op.method, op.path) == ("GET", "/api/v1/widgets")
    )
    assert scanned.labels == tuple(
        "GET · K8s" if has_matches and node_id == json.dumps(matched) else label
        for node_id, label in zip(plain.ids, plain.labels)
    )
    for node_id, value, color, original, hover in zip(
        scanned.ids,
        scanned.values,
        scanned.marker.colors,
        plain.marker.colors,
        scanned.hovertext,
    ):
        node = tuple(json.loads(node_id))
        assert color == ("#FDE68A" if has_matches and node == matched else original)
        hits = int(has_matches and node == matched[: len(node)])
        assert hover.endswith(f"Static matches: {hits}/{value}")


@pytest.mark.parametrize("mode", ["matched", "zero", "off"])
def test_chart_coverage_summary_above_sunburst(
    openapi_spec, widget_coverage, tmp_path, mode
):
    """The scan-only chart summary is visible before the Sunburst.

    Steps: Write HTML with one match, zero matches, or no scan result.
    Expected Result: Scan totals and legend precede the chart; no scan shows neither.
    """
    coverage = None if mode == "off" else widget_coverage
    if mode == "zero":
        widget_coverage.matched.clear()
    operations = run.extract_operations(openapi_spec)
    figure = run.build_figure(operations, coverage)
    output = tmp_path / "chart.html"
    run.write_chart(
        figure,
        openapi_spec,
        "source",
        output,
        run.summarize_resources(operations),
        coverage,
    )
    html = output.read_text(encoding="utf-8")
    panel_start = html.index('<section class="panel chart">')
    plot_start = html.index('<div id="api-chart"')
    before_plot = html[panel_start:plot_start]
    if mode == "off":
        assert '<div class="chart-summary">' not in before_plot
        assert "Static operation coverage" not in html
        assert "Unresolved HTTP requests" not in html
        assert "Scan diagnostics" not in html
    else:
        expected = "16.7% (1/6)" if mode == "matched" else "0.0% (0/6)"
        k8s = "16.7%" if mode == "matched" else "0.0%"
        summary = (
            f"Static operation coverage: {expected} (Steve/K8s/Both: 0.0%/{k8s}/0.0%)"
        )
        assert f"<strong>{summary}</strong>" in before_plot
        assert 'class="match-swatch"' in before_plot
        assert "background:#FDE68A" in html
        assert (
            "Pale yellow marks operations covered through either entry point."
            in before_plot
        )
        assert "Tests were not executed." in before_plot


def test_scan_reports_keep_http_evidence_and_diagnostics_separate(
    openapi_spec, widget_coverage, capsys
):
    """All output formats distinguish HTTP evidence from analysis diagnostics.

    Steps: Report two HTTP methods with the same reason and a payload diagnostic.
    Expected Result: Valid schema v3, distinct CLI counts and separate HTML sections.
    """
    source = "harvester_e2e_tests/test_widgets.py"
    http = Evidence(f"{source}::test_http", "call", (Site(source, 7),))
    helper = Evidence(f"{source}::test_payload", "setup", (Site(source, 4),))
    reason = "dynamic request path"
    diagnostic = "dynamic positional arguments"
    widget_coverage.unresolved.update(
        {("POST", reason): {http}, ("GET", reason): {http}}
    )
    widget_coverage.scan_diagnostics[(diagnostic,)] = {helper}

    report = widget_coverage.report("spec-digest")
    assert report["schema_version"] == 3
    assert [(row["method"], row["reason"]) for row in report["unresolved"]] == [
        ("GET", reason),
        ("POST", reason),
    ]
    assert report["unresolved"][0]["evidence"][0]["test"] == http.test
    [diagnostic_row] = report["scan_diagnostics"]
    assert set(diagnostic_row) == {"reason", "evidence"}
    assert diagnostic_row["reason"] == diagnostic
    assert diagnostic_row["evidence"][0]["test"] == helper.test

    html = run.scan_sections(widget_coverage)
    http_section, diagnostic_section = html.split("<h2>Scan diagnostics", 1)
    assert "Unresolved HTTP requests (2 evidence entries)" in http_section
    assert f"<td>POST</td><td>{reason}</td>" in http_section
    assert diagnostic not in http_section
    assert diagnostic_section.startswith(" (1 evidence entries)")
    assert f"<td>{diagnostic}</td>" in diagnostic_section
    assert reason not in diagnostic_section

    stats = run.summarize_resources(run.extract_operations(openapi_spec))
    run.print_summary(openapi_spec, "source", "output", stats, widget_coverage)
    scanned = capsys.readouterr().out
    assert "Unresolved HTTP requests: 2 evidence entries" in scanned
    assert "Scan diagnostics: 1 evidence entries" in scanned
    run.print_summary(openapi_spec, "source", "output", stats)
    unscanned = capsys.readouterr().out
    assert "Unresolved HTTP requests" not in unscanned
    assert "Scan diagnostics" not in unscanned


@pytest.mark.parametrize(
    ("extra", "total", "coverage_rate", "category_rate"),
    [
        (False, 6, "50.0%", "16.7%"),
        (True, 8, "37.5%", "12.5%"),
    ],
)
def test_operation_coverage_outputs_follow_swagger_denominator(
    openapi_spec,
    widget_coverage,
    tmp_path,
    monkeypatch,
    capsys,
    extra,
    total,
    coverage_rate,
    category_rate,
):
    collection = "/api/v1/widgets"
    item = "/api/v1/namespaces/{namespace}/widgets/{name}"
    openapi_spec["paths"][item] = openapi_spec["paths"].pop(collection + "/{name}")
    if extra:
        openapi_spec["paths"]["/api/v1/other"] = {"get": {}, "post": {}}
    operations = run.extract_operations(openapi_spec)
    evidence = widget_coverage.matched[("GET", collection)]
    widget_coverage.total = len(operations)
    widget_coverage.matched[("POST", collection)] = evidence
    widget_coverage.steve = {
        ("GET", collection): {"/v1/widgets": evidence},
        ("GET", item): {"/v1/widgets/{namespace}/{name}": evidence},
    }
    chart = run.build_figure(operations, widget_coverage)
    assert len(chart.data) == 1
    trace = chart.data[0]
    labels = dict(zip(trace.ids, trace.labels))
    colors = dict(zip(trace.ids, trace.marker.colors))
    plain = run.build_figure(operations).data[0]
    original_colors = dict(zip(plain.ids, plain.marker.colors))
    expected_origins = {
        ("GET", collection): "Both",
        ("POST", collection): "K8s",
        ("GET", item): "Steve",
    }
    for op in operations:
        key = op.method, op.path
        node = json.dumps(op.layers)
        origin = expected_origins.get(key)
        assert labels[node] == (f"{op.method} · {origin}" if origin else op.method)
    covered_ids = {
        json.dumps(op.layers)
        for op in operations
        if (op.method, op.path) in expected_origins
    }
    assert colors == {
        node: run.STATIC_MATCH_COLOR if node in covered_ids else original
        for node, original in original_colors.items()
    }

    monkeypatch.setattr(operation_scan, "scan_tests", lambda *args: widget_coverage)
    source, html, report = (
        tmp_path / name for name in ("spec.json", "chart.html", "scan.json")
    )
    source.write_text(json.dumps(openapi_spec), encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run",
            str(source),
            "--scan-tests",
            "--output",
            str(html),
            "--scan-report",
            str(report),
        ],
    )
    run.main()
    summary = (
        f"Static operation coverage: {coverage_rate} (3/{total}) "
        f"(Steve/K8s/Both: {'/'.join([category_rate] * 3)})"
    )
    assert summary in capsys.readouterr().out
    assert summary in html.read_text(encoding="utf-8")
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["operation_coverage"] == {
        "covered_count": 3,
        "operation_count": total,
        "percent": 300 / total,
        "origins": {
            origin: {"count": 1, "percent": 100 / total}
            for origin in expected_origins.values()
        },
    }
    assert data["matched_count"] == 2
    assert len(data["steve_projected"]) == 2


def test_extract_operations_current_document():
    """The current document is represented without dropping any operation.

    Steps: Read the bundled document and independently count its HTTP method entries.
    Expected Result: 41 paths, 93 operation records, five groups and 14 resources.
    """
    spec = run.read_openapi(str(Path(run.__file__).with_name("swagger.json")))
    operations = run.extract_operations(spec)
    run.validate_operations(spec, operations)
    expected = sum(
        method in item
        for item in spec["paths"].values()
        for method in run.OPENAPI_HTTP_METHODS
    )
    assert len(spec["paths"]) == 41 and len(operations) == expected == 93
    stats = run.summarize_resources(operations)
    assert len(stats) == 5 and sum(row["resources"] for row in stats) == 14
    assert [(row["resources"], row["resource_nodes"]) for row in stats] == [
        (1, 2),
        (8, 16),
        (1, 2),
        (3, 6),
        (1, 1),
    ]
    source_pairs = Counter(
        (path, method.upper())
        for path, item in spec["paths"].items()
        for method in (
            "get",
            "put",
            "post",
            "delete",
            "options",
            "head",
            "patch",
            "trace",
        )
        if method in item
    )
    assert Counter((op.path, op.method) for op in operations) == source_pairs
    trace = run.build_figure(operations).data[0]
    nodes = {
        tuple(json.loads(key)): value for key, value in zip(trace.ids, trace.values)
    }
    resource_nodes = {key for key in nodes if len(key) == 5}
    assert resource_nodes == {op.parts[:5] for op in operations}
    assert len(resource_nodes) == sum(row["resource_nodes"] for row in stats) == 27
    for row in stats:
        assert (
            sum(key[:2] == (row["prefix"], row["group"]) for key in resource_nodes)
            == row["resource_nodes"]
        )
    leaves = {key for key in nodes if len(key) == 7}
    assert leaves == {op.layers for op in operations} and len(leaves) == len(
        source_pairs
    )
    assert all(nodes[key] == 1 for key in leaves)
    assert nodes[()] == sum(source_pairs.values())


def test_chart_output_overwrite(monkeypatch, capsys, tmp_path, openapi_spec):
    """A requested existing destination becomes a standalone chart with escaped metadata.

    Steps: Export hostile title text over an existing custom destination.
    Expected Result: Inline responsive HTML replaces it; title text cannot execute.
    """
    document = tmp_path / "swagger.json"
    openapi_spec["info"]["title"] = "<script>bad()</script>"
    document.write_text(json.dumps(openapi_spec), encoding="utf-8")
    output = tmp_path / "custom.html"
    output.write_text("OLD CONTENT", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["run.py", str(document), "--output", str(output)])
    run.main()
    html = output.read_text(encoding="utf-8")
    assert "OLD CONTENT" not in html
    assert '<div id="api-chart"' in html and "Plotly.newPlot" in html
    assert "min(90vw, 1000px)" in html
    assert "<script src=" not in html and "<script>bad()</script>" not in html
    assert "&lt;script&gt;bad()&lt;/script&gt;" in html
    assert "1 unique resources" in html and "1 resource nodes" in html
    assert "<th>Unique resources</th><th>Resource nodes</th>" in html
    stdout = capsys.readouterr().out
    assert "Version: document-v2" in stdout
    assert "/api/v1/widgets" not in stdout
    assert "Operations:" not in stdout and "Paths:" not in stdout


@pytest.mark.parametrize("symlink", [False, True])
def test_chart_output_input_protection(
    monkeypatch, capsys, tmp_path, openapi_spec, symlink
):
    """Reject the same input/output file, also through a symbolic link.

    Steps: Set output to the input file directly or through a symbolic link.
    Expected Result: Exit status 2 leaves the source unchanged and prints no success.
    """
    document = tmp_path / "swagger.json"
    content = json.dumps(openapi_spec)
    document.write_text(content, encoding="utf-8")
    output = tmp_path / "alias.html" if symlink else document
    if symlink:
        output.symlink_to(document)
    monkeypatch.setattr(sys, "argv", ["run.py", str(document), "--output", str(output)])
    with pytest.raises(SystemExit) as exc:
        run.main()
    assert exc.value.code == 2 and document.read_text(encoding="utf-8") == content
    captured = capsys.readouterr()
    assert "must not overwrite" in captured.err and "Plotted:" not in captured.out


def test_chart_output_missing_parent(monkeypatch, capsys, tmp_path, openapi_spec):
    """A write failure stops before the success message and final summary.

    Steps: Export into a nonexistent parent directory.
    Expected Result: Exit status 2, no directory creation and no success summary.
    """
    document = tmp_path / "swagger.json"
    document.write_text(json.dumps(openapi_spec), encoding="utf-8")
    output = tmp_path / "missing" / "chart.html"
    monkeypatch.setattr(sys, "argv", ["run.py", str(document), "--output", str(output)])
    with pytest.raises(SystemExit) as exc:
        run.main()
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "Cannot write chart" in captured.err
    assert "Plotted:" not in captured.out and "API summary" not in captured.out
    assert not output.parent.exists()


def test_chart_render_failure_stops(monkeypatch, capsys, tmp_path, openapi_spec):
    """An unexpected renderer exception propagates; there is no fallback output.

    Steps: Replace figure construction with a function raising RuntimeError.
    Expected Result: The exception propagates without a chart or success summary.
    """
    document = tmp_path / "swagger.json"
    document.write_text(json.dumps(openapi_spec), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run.py", str(document)])

    def fail(operations):
        raise RuntimeError("Renderer failure")

    monkeypatch.setattr(run, "build_figure", fail)
    with pytest.raises(RuntimeError):
        run.main()
    output = capsys.readouterr().out
    assert "Plotted:" not in output and "API summary" not in output
    assert not (tmp_path / "api_sunburst.html").exists()


def test_chart_parse_failure_stops(monkeypatch, capsys, tmp_path, openapi_spec):
    """Unsupported operations do not produce a partial chart or final summary.

    Steps: Invoke the CLI on a document containing an unsupported status subresource.
    Expected Result: Exit status 2 before plotting, with no output or success summary.
    """
    openapi_spec["paths"]["/api/v1/widgets/{name}/status"] = {"get": {}}
    document = tmp_path / "swagger.json"
    document.write_text(json.dumps(openapi_spec), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run.py", str(document)])
    with pytest.raises(SystemExit) as exc:
        run.main()
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "Unsupported endpoint shape" in captured.err
    assert "Parsing" in captured.out and "Plotting" not in captured.out
    assert "Plotted:" not in captured.out and "API summary" not in captured.out
    assert not (tmp_path / "api_sunburst.html").exists()


def test_validate_operations_independent_oracle(openapi_spec, monkeypatch):
    """Validate complete results independently of extraction and input ordering.

    Steps: Extract all eight methods, extensions and Namespace resource boundaries,
        disable extraction and parsing, then validate the reversed record list.
    Expected Result: Source metadata and routes validate without either producer.
    """
    openapi_spec["paths"].update(
        {
            "x-test": {"get": {"summary": "Not an operation"}},
            "/api/v1/namespaces": {"get": {}},
            "/api/v1/namespaces/{name}": {"get": {}},
            "/api/v1/namespaces/{namespace}": {"get": {}},
            "/api/v1/namespaces/{namespace}/widgets/{id}": {"get": {}},
            "/apis/example.io/v1beta1/widgets": {"get": {}},
        }
    )
    openapi_spec["paths"]["/api/v1/widgets"].update(
        {
            "head": {},
            "options": {},
            "trace": {},
            "x-extra": {},
            "summary": "Path metadata",
        }
    )
    operations = run.extract_operations(openapi_spec)
    namespace_item = next(
        op for op in operations if op.path == "/api/v1/namespaces/{namespace}"
    )
    assert namespace_item.parts == ("/api", "_", "v1", "_", "namespaces", "{namespace}")

    def forbidden(*args):
        pytest.fail("Validation must not reuse extraction or the forward parser")

    monkeypatch.setattr(run, "extract_operations", forbidden)
    monkeypatch.setattr(run, "parse_path", forbidden)
    assert run.validate_operations(openapi_spec, operations[::-1]) is None


@pytest.mark.parametrize(
    "mutation, expected",
    [
        ("missing", "missing=1"),
        ("unexpected", "unexpected=1"),
        ("duplicate", "duplicates=1"),
        ("unexpected_duplicate", "missing=0, unexpected=2, duplicates=1"),
        ("replace_with_duplicate", "missing=1, unexpected=0, duplicates=1"),
        ("path", "missing=1"),
        ("method", "missing=1"),
        ("summary", "metadata mismatch"),
        ("operation_id", "metadata mismatch"),
    ],
)
def test_validate_operations_modified_results(openapi_spec, mutation, expected):
    """Reject dropped, added, duplicated or modified records with safe errors.

    Steps: Mutate one extracted record or its multiplicity while preserving the source.
    Expected Result: DocumentError identifies the mismatch without disclosing metadata.
    """
    operations = run.extract_operations(openapi_spec)
    first = operations[0]
    if mutation == "missing":
        operations.pop()
    elif mutation == "unexpected":
        operations.append(replace(first, path="/api/v1/secret-resource"))
    elif mutation == "duplicate":
        operations.append(first)
    elif mutation == "unexpected_duplicate":
        extra = replace(first, path="/api/v1/secret-resource")
        operations.extend([extra, extra])
    elif mutation == "replace_with_duplicate":
        operations[-1] = first
    elif mutation == "path":
        operations[0] = replace(first, path="/api/v1/secret-resource")
    elif mutation == "method":
        operations[0] = replace(first, method="TRACE")
    else:
        operations[0] = replace(first, **{mutation: "secret-metadata"})
    with pytest.raises(run.DocumentError, match=expected) as exc:
        run.validate_operations(openapi_spec, operations)
    assert "secret-resource" not in str(exc.value)
    assert "secret-metadata" not in str(exc.value)
    assert "List widgets" not in str(exc.value)


@pytest.mark.parametrize(
    "index, value",
    [
        (0, "/apis"),
        (1, "example.io"),
        (2, "v2"),
        (3, "{namespace}"),
        (4, "gadgets"),
        (5, "{name}"),
        (0, "/invalid"),
        (2, "invalid"),
        (3, "{wrong}"),
        (4, "bad/resource"),
        (5, "literal"),
    ],
)
def test_validate_operations_misclassified_parts(openapi_spec, index, value):
    """Detect parser errors even when raw path/method identities remain correct.

    Steps: Alter each route dimension, including valid-looking alternate labels.
    Expected Result: Contract or independent URL reconstruction rejects the change.
    """
    operations = run.extract_operations(openapi_spec)
    parts = list(operations[0].parts)
    parts[index] = value
    operations[0] = replace(operations[0], parts=tuple(parts))
    with pytest.raises(run.DocumentError):
        run.validate_operations(openapi_spec, operations)


@pytest.mark.parametrize(
    "change",
    [
        {"path": None},
        {"method": "get"},
        {"method": None},
        {"parts": []},
        {"parts": ("/api",)},
        {"parts": ("/api", "_", "v1", "_", [], "_")},
    ],
)
def test_validate_operations_invalid_record_shape(openapi_spec, change):
    """Return DocumentError rather than incidental type errors for malformed records.

    Steps: Inject wrong path/method types or invalid route tuple shapes.
    Expected Result: Validation stops explicitly before chart construction.
    """
    operations = run.extract_operations(openapi_spec)
    operations[0] = replace(operations[0], **change)
    with pytest.raises(run.DocumentError):
        run.validate_operations(openapi_spec, operations)


@pytest.mark.parametrize("operations", [None, (), [None], [{}], []])
def test_validate_operations_invalid_container(openapi_spec, operations):
    """Validate the result container as well as each record.

    Steps: Supply an invalid container, invalid record or empty extraction.
    Expected Result: DocumentError is raised without calling plotting code.
    """
    with pytest.raises(run.DocumentError):
        run.validate_operations(openapi_spec, operations)


@pytest.mark.parametrize(
    "spec",
    [
        None,
        {"paths": []},
        {"paths": {}},
        {"paths": {5: {}}},
        {"paths": {"x-only": {}}},
        {"paths": {"/api/v1/widgets": []}},
        {"paths": {"/api/v1/widgets": {"$ref": "#/path"}}},
        {"paths": {"/api/v1/widgets": {"parameters": []}}},
        {"paths": {"/api/v1/widgets": {"get": []}}},
        {"paths": {"/api/v1/widgets": {"get": {"$ref": "#/operation"}}}},
        {"paths": {"/api/v1/widgets": {"get": {"operationId": 5}}}},
    ],
)
def test_validate_operations_invalid_source(spec):
    """Defend the validator's own raw source preconditions.

    Steps: Supply absent paths, malformed objects or unresolved references.
    Expected Result: Validation fails with DocumentError rather than a native type error.
    """
    with pytest.raises(run.DocumentError):
        run.validate_operations(spec, [])


def test_validate_operations_inconsistent_layers(openapi_spec):
    """Reject layer identities that would merge distinct chart leaves.

    Steps: Substitute a record whose layer property drops the actual method identity.
    Expected Result: Validation rejects its labels before a merged leaf can be plotted.
    """

    class BrokenOperation(run.Operation):
        @property
        def layers(self):
            return self.parts + ("GET",)

    operations = run.extract_operations(openapi_spec)
    original = operations[1]
    operations[1] = BrokenOperation(
        original.path,
        original.method,
        original.parts,
        original.summary,
        original.operation_id,
    )
    with pytest.raises(run.DocumentError, match="seven-layer labels mismatch"):
        run.validate_operations(openapi_spec, operations)


@pytest.mark.parametrize("context", ["_", "{namespace}"])
def test_resource_hover_namespace_context(openapi_spec, context):
    """Explain repeated resource sectors without suggesting actual resource scope.

    Steps: Plot widgets with and without a namespace URL segment and inspect hover data.
    Expected Result: Both sectors show the complete Resource-node classification.
    """
    openapi_spec["paths"]["/api/v1/namespaces/{namespace}/widgets"] = {"get": {}}
    trace = run.build_figure(run.extract_operations(openapi_spec)).data[0]
    hover = dict(zip(trace.ids, trace.hovertext))[
        json.dumps(("/api", "_", "v1", context, "widgets"))
    ]
    assert "Resource node" in hover and "Resource: widgets" in hover
    assert f"Namespace context: {context}" in hover and "Version: v1" in hover
    assert "cluster-scoped" not in hover


def test_summarize_resources_namespace_resource():
    """Keep the Namespace resource separate from namespace context branches.

    Steps: Extract Namespace collection/item plus widgets in two URL contexts.
    Expected Result: Two unique resources and three Resource-layer nodes.
    """
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/api/v1/namespaces": {"get": {}},
            "/api/v1/namespaces/{name}": {"get": {}},
            "/api/v1/widgets": {"get": {}},
            "/api/v1/namespaces/{namespace}/widgets": {"get": {}},
        },
    }
    operations = run.extract_operations(spec)
    run.validate_operations(spec, operations)
    assert run.summarize_resources(operations) == [
        {
            "prefix": "/api",
            "group": "_",
            "versions": ["v1"],
            "resources": 2,
            "resource_nodes": 3,
        }
    ]


def test_chart_validation_failure_preserves_output(
    monkeypatch, capsys, tmp_path, openapi_spec
):
    """Stop before statistics or plotting when extraction returns plausible bad data.

    Steps: Replace one operation with a duplicate and invoke the CLI over existing HTML.
    Expected Result: Exit status 2, safe diagnostics, no downstream work or output changes.
    """
    document = tmp_path / "swagger.json"
    document.write_text(json.dumps(openapi_spec), encoding="utf-8")
    output = tmp_path / "existing.html"
    output.write_bytes(b"KEEP EXISTING HTML")
    operations = run.extract_operations(openapi_spec)
    operations[-1] = operations[0]
    monkeypatch.setattr(run, "extract_operations", lambda spec: operations)

    def forbidden(*args):
        pytest.fail(
            "Invalid extraction must stop before statistics, plotting or writing"
        )

    for symbol in (
        "summarize_resources",
        "build_figure",
        "write_chart",
        "print_summary",
    ):
        monkeypatch.setattr(run, symbol, forbidden)
    monkeypatch.setattr(sys, "argv", ["run.py", str(document), "--output", str(output)])
    with pytest.raises(SystemExit) as exc:
        run.main()
    assert exc.value.code == 2 and output.read_bytes() == b"KEEP EXISTING HTML"
    captured = capsys.readouterr()
    assert "missing=1, unexpected=0, duplicates=1" in captured.err
    assert "Parsing" in captured.out and "Plotting" not in captured.out
    assert "Plotted:" not in captured.out and "API summary" not in captured.out
