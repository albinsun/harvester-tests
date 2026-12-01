# OpenAPI API inventory

Generate an interactive seven-layer Sunburst from a local OpenAPI 3.0.x JSON
document or an HTTP(S) JSON URL. This inventories **document-defined operations**
and can show static operation coverage; it does not verify a cluster or run E2E tests.

## Install

Python 3.8+ is required. From the repository root, activate the repository virtual
environment and install this tool's independent hash-locked dependencies:

```bash
source venv/bin/activate
python -m pip install --require-hashes -r api_coverage/requirements.txt
```

Plotly is the visualization dependency. Its transitive dependencies are pinned
to releases supporting Python 3.8; cluster test requirements are not changed.
Runtime validation is performed with the selected repository Python environment.

Regenerate the lock with the repository's pip-tools workflow:

```bash
pip-compile --allow-unsafe --generate-hashes --output-file=api_coverage/requirements.txt api_coverage/requirements.in
```

## Run

```bash
python api_coverage/run.py
python api_coverage/run.py api_coverage/swagger.json --output /tmp/apis.html
python api_coverage/run.py https://example.test/openapi.json --output /tmp/remote-apis.html
```

Replace the example URL with your OpenAPI 3.0.x JSON endpoint.

The default input is the JSON next to the script, regardless of the current
working directory. The default output is **api_sunburst.html in the current
working directory**. Every successful invocation writes a complete standalone
HTML file with inline Plotly.js: open it manually in a browser, including offline.
No server, CDN or automatic browser launch is required.

An existing output is overwritten without prompting. Parent directories must
exist. The resolved output must not be the input file (including symbolic links).
Avoid sharing generated HTML if document metadata or endpoints are sensitive.

URLs use a 30-second socket timeout and normal TLS certificate verification.
The original URL is used for fetching, but user information, query values and
fragments are redacted when displaying Source. This does not sanitize arbitrary
secrets in URL path segments or in document content. Use JSON URLs, not Swagger UI
pages; authentication options and API discovery are outside this tool's scope.

## Static operation coverage

Run with `--scan-tests` to analyze E2E test source. The summary above the chart
shows matched operations / all document operations (percentage), counting each
HTTP method and original path template pair once. Only matched outer-ring HTTP
method sectors are pale yellow; inner sectors and unmatched methods keep their
group colors. Hover shows the matching ratio for the selected sector, while the
summary stays global when focusing on a branch. A static match is not evidence
that the test ran. Without `--scan-tests`, no coverage summary or colors are shown.

## Seven layers

| Layer | Values |
| --- | --- |
| API prefix | /api, /apis |
| Group | group name; _ for the empty core API group |
| Version | v1, v1beta1, etc. from the URL |
| Namespace context | {namespace} when present; _ otherwise |
| Resource | URL resource name, e.g. persistentvolumeclaims |
| Resource selector | {name} (or another item placeholder); _ for a collection |
| HTTP method | Methods explicitly defined in the document |

The central total node is not an additional classification layer. All seven
layers are rendered initially. Click a sector to focus, then click the center to
return. Long labels can be inspected through hover and focused views.

Colors identify prefix/group combinations and are inherited by descendants;
the center and prefix layer are neutral. Wedge area counts each original
**path + HTTP method** as one operation. Parent values sum child operation values.
Hover shows the original path, method, summary and operationId at method leaves.
Resource-layer hover shows the prefix, group, version, namespace context and
resource name, so repeated resource names can be distinguished.

Underscores are chart placeholders, not additions to actual URLs. Namespace `_`
only means **no namespace context in the URL**; it does not distinguish
cluster-scoped resources from cross-namespace listings. There is no discovery
lookup or manually maintained scope mapping.

`/api/v1/namespaces` and `/api/v1/namespaces/{name}` address the Namespace resource,
while `/api/v1/namespaces/{namespace}/widgets` addresses namespaced widgets.
This first version accepts standard collection/item templates only. Unsupported
prefixes, versions, subresources, unresolved Path Item `$ref` and malformed fields
stop processing rather than truncating or skipping operations. This is not a full
OpenAPI schema validator. OpenAPI 2.x and 3.1.x are not supported.

## CLI output and statistics

Stdout reports Reading file / Fetching URL, Parsing, Plotting, then Plotted only
after export succeeds. The final summary contains Title, Version, OpenAPI, Source,
Output, total Groups/Unique resources/Resource nodes, and a per-group table with
Prefix, Group, API versions, Unique resources and Resource nodes columns.
Without `--scan-tests`, it does not list individual paths/methods or report
Paths/Operations totals. With scanning enabled, it adds static coverage totals
and a separate list of resolved operations outside the OpenAPI document.
Errors go to stderr with a nonzero exit status; unrecoverable exceptions stop
execution. No final success summary is printed after a failed stage.

The two resource metrics use different identities:

- **Unique resources**: distinct `(prefix, group, resource)` tuples. Versions and
	namespace contexts do not multiply this count. Identical names in different
	groups count separately. The internal `resources` field retains this meaning.
- **Resource nodes**: distinct `(prefix, group, version, namespace context, resource)`
	tuples, matching the Resource-layer sectors in the chart. Versions and namespace
	contexts create separate nodes. Collection/item selectors and HTTP methods do
	not multiply either metric.

For example, `/apis/harvesterhci.io/v1beta1/keypairs` and
`/apis/harvesterhci.io/v1beta1/namespaces/{namespace}/keypairs` contribute one unique
resource but two resource nodes. Neither node count represents live object counts.

The current bundled document contains **14 unique resources and 27 resource nodes**:

| Prefix | Group | Unique resources | Resource nodes |
| --- | --- | ---: | ---: |
| /api | _ | 1 | 2 |
| /apis | harvesterhci.io | 8 | 16 |
| /apis | k8s.cni.cncf.io | 1 | 2 |
| /apis | kubevirt.io | 3 | 6 |
| /apis | network.harvesterhci.io | 1 | 1 |

Totals sum the per-group counts. Chart wedge area still counts operations, not
unique resources or resource nodes. Metadata Version is info.version; API versions
in the table come from path URLs and may be different.

## Extraction validation

During Parsing, `validate_operations(spec, operations)` independently indexes raw
source path/method identities and checks the extracted records before any
statistics, plotting or output writes. It checks exact multiplicities (including
missing, unexpected and duplicate records), original summary/operationId values,
and route labels by reconstructing the original URL. It does not rerun extraction
or the forward path parser as its validation oracle. Seven-layer identities must
also remain unique so chart leaves cannot silently merge.

Any mismatch raises a document error and exits nonzero before touching an existing
output. Diagnostics identify the mismatch category without echoing paths or
metadata. Validation runs even when Python assertions are disabled. This checks
extraction fidelity, not full OpenAPI schema validity or real cluster support.
Duplicate JSON object keys already discarded by JSON decoding cannot be detected
by this post-extraction check.

## Verify without a cluster

From the repository root with the virtual environment active:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest api_coverage/test_run.py
python -m flake8 --config=tox.ini api_coverage/run.py api_coverage/test_run.py
python -m ruff format --check api_coverage/run.py api_coverage/test_run.py
```

Disabling third-party pytest auto-loading isolates these tests from unrelated
plugins. Existing pytest-html settings in tox.ini may produce configuration
warnings when that plugin is not loaded.