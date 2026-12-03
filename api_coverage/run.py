import argparse
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from html import escape
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import urlopen


OPENAPI_HTTP_METHODS = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)
URL_TIMEOUT = 30
STATIC_MATCH_COLOR = "#FDE68A"
LAYERS = (
    "API prefix",
    "Group",
    "Version",
    "Namespace context",
    "Resource",
    "Resource selector",
    "HTTP method",
)


class DocumentError(ValueError):
    """An input document cannot be represented without losing API information."""


@dataclass(frozen=True)
class Operation:
    """One original path/method pair and its seven chart labels."""

    path: str
    method: str
    parts: tuple
    summary: str = ""
    operation_id: str = ""
    named_json_status: int = 0

    @property
    def layers(self):
        return self.parts + (self.method,)


def parse_path(path):
    """Split standard Kubernetes collection/item URLs, without inferring scope."""
    segments = path.split("/")
    if segments[0] or any(not segment for segment in segments[1:]):
        raise DocumentError(f"Invalid path template: {path}")
    segments = segments[1:]
    if len(segments) >= 3 and segments[0] == "api":
        prefix, group, version, tail = "/api", "_", segments[1], segments[2:]
    elif len(segments) >= 4 and segments[0] == "apis":
        prefix, group, version, tail = "/apis", segments[1], segments[2], segments[3:]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", group):
            raise DocumentError(f"Unsupported API group in path: {path}")
    else:
        raise DocumentError(f"Unsupported API path: {path}")
    if not re.fullmatch(r"v[0-9]+(?:(?:alpha|beta)[0-9]+)?", version):
        raise DocumentError(f"Unsupported API version in path: {path}")

    namespace = "_"
    # 'namespaces' is itself a resource unless it introduces another resource.
    if len(tail) >= 3 and tail[:2] == ["namespaces", "{namespace}"]:
        namespace, tail = tail[1], tail[2:]
    if len(tail) not in (1, 2) or not re.fullmatch(r"[a-z][a-z0-9-]*", tail[0]):
        raise DocumentError(f"Unsupported endpoint shape: {path}")
    selector = tail[1] if len(tail) == 2 else "_"
    if len(tail) == 2 and not re.fullmatch(r"\{[A-Za-z_][A-Za-z0-9_]*\}", selector):
        raise DocumentError(f"Unsupported item selector or subresource: {path}")
    return prefix, group, version, namespace, tail[0], selector


def _object(value):
    return value if isinstance(value, dict) else {}


def _resolve_schema(spec, schema):
    """Follow only bounded, unambiguous in-document references and wrappers."""
    for _ in range(8):
        schema = _object(schema)
        if "$ref" in schema:
            ref = schema["$ref"]
            if len(schema) != 1 or not isinstance(ref, str) or not ref.startswith("#/"):
                return {}
            keys = ref[2:].split("/", 16)
            if len(keys) > 16:
                return {}
            schema = spec
            for key in keys:
                if re.search(r"~(?![01])", key):
                    return {}
                schema = _object(schema).get(key.replace("~1", "/").replace("~0", "~"))
        elif "allOf" in schema:
            wrapped = schema["allOf"]
            if (
                not isinstance(wrapped, list)
                or len(wrapped) != 1
                or set(schema) - {"allOf", "default", "description", "title"}
            ):
                return {}
            schema = wrapped[0]
        else:
            return schema
    return {}


def _named_json_status(spec, method, parts, operation):
    # This is the standard Kubernetes read/create contract, not generic JSON inference.
    status = {("post", True): 201, ("get", False): 200}.get((method, parts[-1] == "_"))
    if not status:
        return 0
    response = _resolve_schema(
        spec, _object(operation.get("responses")).get(str(status))
    )
    media = _object(_object(response.get("content")).get("application/json"))
    schema = _resolve_schema(spec, media.get("schema"))
    props = _object(schema.get("properties"))
    meta = _resolve_schema(spec, props.get("metadata"))
    canonical = _resolve_schema(
        spec, {"$ref": "#/components/schemas/k8s.io.v1.ObjectMeta"}
    )
    name = _resolve_schema(spec, _object(meta.get("properties")).get("name"))
    if (
        schema.get("type") == "object"
        and not {"oneOf", "anyOf", "not", "items"}.intersection(schema)
        and "items" not in props
        and all(
            _object(props.get(key)).get("type") == "string"
            for key in ("apiVersion", "kind")
        )
        and meta is canonical
        and name.get("type") == "string"
        and not any(node.get("nullable") is True for node in (schema, meta, name))
    ):
        return status
    return 0


def extract_operations(spec):
    """Validate supported document fields and retain every HTTP operation."""
    if not isinstance(spec, dict):
        raise DocumentError("OpenAPI document must be an object")
    version = spec.get("openapi", "")
    if not isinstance(version, str) or not re.fullmatch(r"3\.0\.[0-9]+", version):
        raise DocumentError("Only OpenAPI 3.0.x documents are supported")
    info = spec.get("info", {})
    if not isinstance(info, dict):
        raise DocumentError("info must be an object")
    for field in ("title", "version", "description"):
        if field in info and not isinstance(info[field], str):
            raise DocumentError(f"info.{field} must be a string")
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise DocumentError("paths must be a nonempty object")

    operations = []
    for path, item in paths.items():
        if path.startswith("x-"):
            continue
        if not isinstance(item, dict):
            raise DocumentError(f"Path Item must be an object: {path}")
        if "$ref" in item:
            raise DocumentError(f"Path Item $ref resolution is not supported: {path}")
        parts = parse_path(path)
        methods = [method for method in OPENAPI_HTTP_METHODS if method in item]
        if not methods:
            raise DocumentError(f"No HTTP operations defined for path: {path}")
        for method in methods:
            operation = item[method]
            if not isinstance(operation, dict) or "$ref" in operation:
                raise DocumentError(
                    f"Invalid Operation Object: {method.upper()} {path}"
                )
            for field in ("summary", "operationId"):
                if field in operation and not isinstance(operation[field], str):
                    raise DocumentError(
                        f"{field} must be a string: {method.upper()} {path}"
                    )
            operations.append(
                Operation(
                    path,
                    method.upper(),
                    parts,
                    operation.get("summary", ""),
                    operation.get("operationId", ""),
                    _named_json_status(spec, method, parts, operation),
                )
            )
    if not operations:
        raise DocumentError("No HTTP operations available to plot")
    return operations


def _source_operations(spec):
    """Index raw source identities and metadata without using the route parser."""
    paths = spec.get("paths") if isinstance(spec, dict) else None
    if not isinstance(paths, dict) or not paths:
        raise DocumentError("Validation requires a nonempty source paths object")
    expected = {}
    for path, item in paths.items():
        if not isinstance(path, str):
            raise DocumentError("Validation source path must be a string")
        if path.startswith("x-"):
            continue
        if not isinstance(item, dict) or "$ref" in item:
            raise DocumentError("Validation source Path Item is invalid or unresolved")
        methods = [method for method in OPENAPI_HTTP_METHODS if method in item]
        if not methods:
            raise DocumentError("Validation source path has no HTTP operations")
        for method in methods:
            data = item[method]
            if not isinstance(data, dict) or "$ref" in data:
                raise DocumentError("Validation source Operation Object is invalid")
            metadata = (data.get("summary", ""), data.get("operationId", ""))
            if not all(isinstance(value, str) for value in metadata):
                raise DocumentError("Validation source operation metadata is invalid")
            expected[(path, method.upper())] = metadata
    if not expected:
        raise DocumentError("Validation source has no HTTP operations")
    return expected


def _reconstruct_path(parts):
    """Check label contracts and independently render their original URL template."""
    if (
        not isinstance(parts, tuple)
        or len(parts) != 6
        or not all(isinstance(part, str) for part in parts)
    ):
        raise DocumentError("Validation route parts must be six strings in a tuple")
    prefix, group, version, namespace, resource, selector = parts
    if prefix == "/api" and group == "_":
        segments = ["api", version]
    elif prefix == "/apis" and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", group):
        segments = ["apis", group, version]
    else:
        raise DocumentError("Validation API prefix/group mismatch")
    if not re.fullmatch(r"v[0-9]+(?:(?:alpha|beta)[0-9]+)?", version):
        raise DocumentError("Validation API version is invalid")
    if namespace == "{namespace}":
        segments.extend(["namespaces", namespace])
    elif namespace != "_":
        raise DocumentError("Validation namespace context is invalid")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", resource):
        raise DocumentError("Validation resource is invalid")
    segments.append(resource)
    if selector != "_":
        if not re.fullmatch(r"\{[A-Za-z_][A-Za-z0-9_]*\}", selector):
            raise DocumentError("Validation resource selector is invalid")
        segments.append(selector)
    return "/" + "/".join(segments)


def validate_operations(spec, operations):
    """Reject missing, extra, duplicate, misclassified or modified extracted records.

    Compare raw source identities with multiplicity, then independently reconstruct
    routes and verify metadata. Do not reuse extraction or forward path parsing.
    Errors intentionally omit source paths and metadata, which may contain secrets.
    """
    expected = _source_operations(spec)
    if not isinstance(operations, list):
        raise DocumentError("Validation operations must be a list")
    for operation in operations:
        if not isinstance(operation, Operation) or not isinstance(operation.path, str):
            raise DocumentError("Validation operation record is invalid")
        if not isinstance(operation.method, str) or operation.method not in {
            method.upper() for method in OPENAPI_HTTP_METHODS
        }:
            raise DocumentError("Validation HTTP method is invalid")
    actual = Counter((operation.path, operation.method) for operation in operations)
    wanted = Counter({identity: 1 for identity in expected})
    if actual != wanted:
        raise DocumentError(
            "Operation validation failed: "
            f"missing={sum((wanted - actual).values())}, "
            f"unexpected={sum(count for key, count in actual.items() if key not in wanted)}, "
            f"duplicates={sum(count - 1 for count in actual.values())}"
        )
    leaves = set()
    for operation in operations:
        if _reconstruct_path(operation.parts) != operation.path:
            raise DocumentError("Validation route reconstruction mismatch")
        if (operation.summary, operation.operation_id) != expected[
            (operation.path, operation.method)
        ]:
            raise DocumentError("Validation operation metadata mismatch")
        if operation.layers != operation.parts + (operation.method,):
            raise DocumentError("Validation seven-layer labels mismatch")
        if operation.layers in leaves:
            raise DocumentError("Validation chart leaf collision")
        leaves.add(operation.layers)


def summarize_resources(operations):
    """Count unique names and distinct Resource-layer nodes within each group."""
    groups = {}
    for operation in operations:
        prefix, group, version, _, resource, _ = operation.parts
        entry = groups.setdefault(
            (prefix, group), {"versions": set(), "resources": set(), "nodes": set()}
        )
        entry["versions"].add(version)
        entry["resources"].add(resource)
        entry["nodes"].add(operation.parts[:5])
    return [
        {
            "prefix": prefix,
            "group": group,
            "versions": sorted(entry["versions"]),
            "resources": len(entry["resources"]),
            "resource_nodes": len(entry["nodes"]),
        }
        for (prefix, group), entry in sorted(groups.items())
    ]


def build_figure(operations, coverage=None):
    """Create a full-depth chart; operation leaves weigh one, branches sum leaves."""
    import plotly.graph_objects as go
    from plotly.colors import qualitative

    groups = sorted({operation.parts[:2] for operation in operations})
    colors = {
        group: qualitative.Dark24[i % len(qualitative.Dark24)]
        for i, group in enumerate(groups)
    }
    nodes = {
        (): {
            "label": "API operations",
            "value": 0,
            "color": "#e2e8f0",
            "hover": "OpenAPI document operations",
        }
    }
    for operation in operations:
        nodes[()]["value"] += 1
        for depth in range(1, len(LAYERS) + 1):
            key = operation.layers[:depth]
            node = nodes.setdefault(
                key,
                {
                    "label": key[-1],
                    "value": 0,
                    "color": colors[key[:2]] if depth >= 2 else "#cbd5e1",
                    "hover": f"{LAYERS[depth - 1]}: {escape(key[-1])}",
                },
            )
            node["value"] += 1
            if depth == 5:
                node["hover"] = "Resource node<br>" + "<br>".join(
                    f"{layer}: {escape(value)}" for layer, value in zip(LAYERS[:5], key)
                )
            if depth == len(LAYERS):
                node["hover"] = (
                    f"<b>{operation.method} {escape(operation.path)}</b><br>"
                    f"Summary: {escape(operation.summary or '(not provided)')}<br>"
                    f"Operation ID: {escape(operation.operation_id or '(not provided)')}"
                )

    if coverage is not None:
        hits = Counter()
        for operation in operations:
            identity = (operation.method, operation.path)
            origin = coverage.origin(identity)
            if origin:
                leaf = nodes[operation.layers]
                leaf["label"] += f" · {origin}"
                leaf["hover"] += f"<br>Entry point: {origin}"
                for path in sorted(coverage.steve.get(identity, {})):
                    leaf["hover"] += f"<br>Steve path: {escape(path)}"
                leaf["color"] = STATIC_MATCH_COLOR
                for depth in range(len(LAYERS) + 1):
                    hits[operation.layers[:depth]] += 1
        for key, node in nodes.items():
            node["hover"] += f"<br>Static matches: {hits[key]}/{node['value']}"

    def node_id(key):
        return json.dumps(key, ensure_ascii=True)

    figure = go.Figure(
        go.Sunburst(
            ids=[node_id(key) for key in nodes],
            parents=[node_id(key[:-1]) if key else "" for key in nodes],
            labels=[escape(node["label"]) for node in nodes.values()],
            values=[node["value"] for node in nodes.values()],
            marker={
                "colors": [node["color"] for node in nodes.values()],
                "line": {"color": "white", "width": 1},
            },
            hovertext=[node["hover"] for node in nodes.values()],
            hovertemplate="%{hovertext}<br>Operations: %{value}<extra></extra>",
            branchvalues="total",
            maxdepth=-1,
            sort=False,
            insidetextorientation="radial",
            textinfo="label",
            textfont={"size": 12},
        )
    )
    figure.update_layout(
        margin={"t": 20, "b": 20, "l": 20, "r": 20},
        paper_bgcolor="white",
        font={"family": "Arial, sans-serif", "color": "#0f172a"},
    )
    return figure


def evidence_count(entries):
    return sum(len(items) for items in entries.values())


def scan_sections(coverage):
    """Render evidence separately from Plotly's document-only hierarchy."""
    if coverage is None:
        return ""

    def table(entries, headings):
        rows = []
        for key, evidence in sorted(entries.items()):
            cells = "".join(f"<td>{escape(value)}</td>" for value in key)
            details = "".join(
                f"<li>{escape(item.test)} ({escape(item.phase)}): "
                + " → ".join(escape(f"{site.file}:{site.line}") for site in item.chain)
                + (
                    "; template: "
                    + ", ".join(escape(f"{s.file}:{s.line}") for s in item.templates)
                    if item.templates
                    else ""
                )
                + "</li>"
                for item in sorted(evidence)[:5]
            )
            rows.append(
                f"<tr>{cells}<td><details><summary>{len(evidence)} evidence entries"
                f"</summary><ul>{details}</ul></details></td></tr>"
            )
        if not rows:
            return "<p>None found.</p>"
        headers = "".join(f"<th>{heading}</th>" for heading in headings)
        return (
            f"<table><thead><tr>{headers}<th>Source evidence</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    unresolved = evidence_count(coverage.unresolved)
    diagnostics = evidence_count(coverage.scan_diagnostics)
    return f"""<section class="panel scan"><h2>Exact K8s operation matches</h2>
<p>Operations without a static match may be outside the scanner's supported Python patterns.
Evidence previews show up to five entries.</p>
<p>Test definitions analyzed: {coverage.test_count}.</p>
{table(coverage.matched, ("Method", "OpenAPI path template"))}</section>
<section class="panel scan">
<h2>Steve correspondences</h2>
<p>Projected onto a unique Swagger operation; no Native request is implied.</p>
{table(coverage.steve_evidence(), ("Method", "OpenAPI path template", "Steve path template"))}
</section>
<section class="panel scan">
<h2>Steve requests without a unique correspondence ({len(coverage.unplaced_steve)})</h2>
{table(coverage.unplaced_steve, ("Method", "Steve path template", "Reason"))}</section>
<section class="panel scan">
<h2>Out of scope — not in this OpenAPI document ({len(coverage.outside)})</h2>
<p>Not exact matches. A Steve correspondence above may still cover a Swagger operation.
This does not imply the server rejects the request.</p>
{table(coverage.outside, ("Method", "Path template"))}</section>
<section class="panel scan"><h2>Unresolved HTTP requests ({unresolved} evidence entries)</h2>
<p>Reached a Harvester HTTP call in source, but could not classify its route.</p>
{table(coverage.unresolved, ("Method", "Reason"))}</section>
<section class="panel scan"><h2>Scan diagnostics ({diagnostics} evidence entries)</h2>
<p>Analysis limitations; these entries do not establish an HTTP request.</p>
{table(coverage.scan_diagnostics, ("Reason",))}</section>"""


def write_chart(figure, spec, source, output, stats, coverage=None):
    """Export a self-contained HTML document, overwriting an existing destination."""
    title = escape(spec.get("info", {}).get("title", "OpenAPI document"))
    version = escape(spec.get("info", {}).get("version", "(not provided)"))
    rows = "".join(
        f"<tr><td>{escape(row['prefix'])}</td><td>{escape(row['group'])}</td>"
        f"<td>{escape(', '.join(row['versions']))}</td><td>{row['resources']}</td>"
        f"<td>{row['resource_nodes']}</td></tr>"
        for row in stats
    )
    chart = figure.to_html(
        full_html=False,
        include_plotlyjs=True,
        auto_play=False,
        config={"responsive": True, "displaylogo": False},
        div_id="api-chart",
        default_height="min(90vw, 1000px)",
    )
    chart_summary = ""
    if coverage is not None:
        chart_summary = f"""<div class="chart-summary">
<strong>{escape(coverage.summary)}</strong>
<p class="hint"><span class="match-swatch" aria-hidden="true"></span>
Pale yellow marks operations covered through either entry point.
Steve / K8s / Both show the source entry points.
Tests were not executed.</p>
</div>"""
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} — API inventory</title>
<style>
body{{margin:0;background:#f1f5f9;color:#0f172a;font:15px Arial,sans-serif}}
main{{max-width:1400px;margin:32px auto;padding:0 24px}}
header,.panel{{background:white;border:1px solid #e2e8f0;border-radius:16px;
padding:24px;margin-bottom:20px;box-shadow:0 4px 18px #0f172a08}}
h1{{margin:8px 0 16px;font-size:30px}} .eyebrow{{color:#64748b;letter-spacing:2px}}
.source{{overflow-wrap:anywhere;color:#475569}} .hint{{color:#64748b;line-height:1.6}}
table{{border-collapse:collapse;width:100%;margin-top:16px}}
th,td{{padding:12px;text-align:left;border-bottom:1px solid #e2e8f0}}
th{{color:#64748b}} .chart{{padding:0;overflow:hidden}}
.chart-summary{{padding:16px 24px;border-bottom:1px solid #e2e8f0}}
.chart-summary .hint{{margin:4px 0 0}}
.match-swatch{{display:inline-block;width:1em;height:1em;vertical-align:-0.15em;
background:{STATIC_MATCH_COLOR};border:1px solid #a16207;border-radius:3px}}
.scan{{overflow-x:auto;overflow-wrap:anywhere}}
</style></head><body><main>
<header><div class="eyebrow">OPENAPI INVENTORY</div><h1>{title}</h1>
<p>Version: {version} · OpenAPI: {escape(spec["openapi"])}</p>
<p class="source">Source: {escape(source)}</p>
<p>{len(stats)} groups · {sum(row["resources"] for row in stats)} unique resources ·
{sum(row["resource_nodes"] for row in stats)} resource nodes</p>
<p class="hint">Document-defined API operations, not verified cluster support.
Click a sector to focus; click the center to return. Wedge area counts operations.</p>
</header><section class="panel chart">{chart_summary}{chart}</section>
<section class="panel"><h2>Reading the seven layers</h2>
<p class="hint">API prefix → Group → Version → Namespace context → Resource →
Resource selector → HTTP method. Colors identify groups; prefix/center are neutral.</p>
<p class="hint">_ means no value: empty core group, no namespace segment, or collection
without an item name. No namespace segment does not imply cluster scope.</p>
<p class="hint">Unique resources count names within each prefix/group. Resource nodes
count each version/namespace context branch separately; selectors and methods do not
multiply either count. Wedge area still counts operations, not resource nodes.</p>
<table><thead><tr><th>Prefix</th><th>Group</th><th>API versions</th>
<th>Unique resources</th><th>Resource nodes</th>
</tr></thead><tbody>{rows}</tbody></table></section>
{scan_sections(coverage)}
</main></body></html>"""
    output.write_text(html, encoding="utf-8")


def describe_source(source):
    """Resolve local paths and redact URL credentials, query values, and fragments."""
    parts = urlsplit(source)
    if parts.scheme.lower() not in ("http", "https"):
        return str(Path(source).expanduser().resolve())

    netloc = parts.netloc
    if "@" in netloc:
        netloc = "[REDACTED]@" + netloc.rsplit("@", 1)[1]
    query = urlencode(
        [
            (key, "[REDACTED]" if value else "")
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ],
        safe="[]",
    )
    fragment = "[REDACTED]" if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def read_openapi(source):
    """Read an OpenAPI JSON file or HTTP(S) URL without disabling TLS verification."""
    if urlsplit(source).scheme.lower() in ("http", "https"):
        with urlopen(source, timeout=URL_TIMEOUT) as response:
            return json.load(response)

    with Path(source).expanduser().open(encoding="utf-8") as stream:
        return json.load(stream)


def print_summary(spec, source, output, stats, coverage=None):
    """Print inventory and optional static coverage diagnostics."""
    info = spec.get("info", {})
    print("\nAPI summary")
    print(f"Title: {info.get('title', '(not provided)')}")
    print(f"Version: {info.get('version', '(not provided)')}")
    print(f"OpenAPI: {spec['openapi']}")
    print(f"Source: {source}")
    print(f"Output: {output}")
    print(f"Groups: {len(stats)}")
    print(f"Unique resources: {sum(row['resources'] for row in stats)}")
    print(f"Resource nodes: {sum(row['resource_nodes'] for row in stats)}")
    print("Resource nodes count version/namespace context branches separately.")
    rows = [
        ("Prefix", "Group", "API versions", "Unique resources", "Resource nodes")
    ] + [
        (
            row["prefix"],
            row["group"],
            ", ".join(row["versions"]),
            str(row["resources"]),
            str(row["resource_nodes"]),
        )
        for row in stats
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(5)]
    print()
    for row in rows:
        print(
            "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
        )
    if coverage is not None:
        print(f"\n{coverage.summary}")
        print(f"Test definitions analyzed: {coverage.test_count}")
        print("Static source matches only; tests were not executed.")
        print(
            f"Unresolved HTTP requests: {evidence_count(coverage.unresolved)} evidence entries"
        )
        print(
            f"Scan diagnostics: {evidence_count(coverage.scan_diagnostics)} evidence entries"
        )
        print(
            f"Steve requests without a unique correspondence ({len(coverage.unplaced_steve)}):"
        )
        for method, path, reason in sorted(coverage.unplaced_steve):
            print(f"  {method} {path}: {reason}")
        print(f"Out of scope — not in this OpenAPI document ({len(coverage.outside)}):")
        for method, path in sorted(coverage.outside):
            print(f"  {method} {path}")
        if not coverage.outside:
            print("  None found.")


def main():
    """Read a local or remote OpenAPI JSON document and display its summary."""
    parser = argparse.ArgumentParser(description=__doc__ or "Summarize Harvester APIs.")
    parser.add_argument(
        "swagger_file",
        nargs="?",
        default=str(Path(__file__).with_name("swagger.json")),
        help="OpenAPI JSON file or HTTP(S) URL (default: swagger.json next to this script)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("api_sunburst.html"),
        help="HTML destination (default: ./api_sunburst.html; existing file is overwritten)",
    )
    parser.add_argument(
        "--scan-tests", action="store_true", help="Statically analyze e2e test calls"
    )
    parser.add_argument(
        "--scan-report", type=Path, help="Write full static evidence as JSON"
    )
    args = parser.parse_args()
    if args.scan_report and not args.scan_tests:
        parser.error("--scan-report requires --scan-tests")
    try:
        source = describe_source(args.swagger_file)
        remote = urlsplit(args.swagger_file).scheme.lower() in ("http", "https")
        output = args.output.expanduser().resolve()
        input_path = None if remote else Path(args.swagger_file).expanduser().resolve()
        report = args.scan_report.expanduser().resolve() if args.scan_report else None
        if output == input_path:
            parser.error("Output must not overwrite the input document")
        if report is not None and (
            report in (output, input_path) or report.suffix != ".json"
        ):
            parser.error("Scan report requires a separate .json destination")
        if args.scan_tests and output.suffix not in (".html", ".htm"):
            parser.error("Static scan output requires an HTML destination")
        print("Fetching URL" if remote else "Reading file", flush=True)
        spec = read_openapi(args.swagger_file)
    except HTTPError as exc:
        parser.error(f"Cannot read OpenAPI document: HTTP {exc.code}")
    except (OSError, UnicodeError, ValueError) as exc:
        # Exception text may contain URLs or response content with secrets.
        parser.error(f"Cannot read OpenAPI document: {type(exc).__name__}")

    print("Parsing", flush=True)
    try:
        operations = extract_operations(spec)
        validate_operations(spec, operations)
    except DocumentError as exc:
        parser.error(str(exc))
    coverage = None
    report_json = None
    if args.scan_tests:
        if __package__:
            from .operation_scan import ScanError, scan_tests
        else:
            from operation_scan import ScanError, scan_tests

        print("Scanning e2e test source", flush=True)
        try:
            coverage = scan_tests(Path(__file__).resolve().parents[1], operations)
            if report is not None:
                digest = hashlib.sha256(
                    json.dumps(spec, sort_keys=True).encode()
                ).hexdigest()
                report_json = json.dumps(coverage.report(digest), indent=2) + "\n"
        except ScanError as exc:
            parser.error(str(exc))
    stats = summarize_resources(operations)
    print("Plotting", flush=True)
    try:
        if coverage is None:
            figure = build_figure(operations)
            write_chart(figure, spec, source, output, stats)
        else:
            figure = build_figure(operations, coverage)
            write_chart(figure, spec, source, output, stats, coverage)
            if report is not None and report_json is not None:
                report.write_text(report_json, encoding="utf-8")
    except ImportError:
        parser.error("Plotly is required; install the api_coverage requirements")
    except OSError as exc:
        parser.error(f"Cannot write chart: {type(exc).__name__}")
    print(f"Plotted: {output}", flush=True)
    print_summary(spec, source, output, stats, coverage)


if __name__ == "__main__":
    main()
