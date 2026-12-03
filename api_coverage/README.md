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
shows covered operations / all operations parsed from the current document. Each
HTTP method and original path template pair counts once. The `Steve/K8s/Both`
percentages use the same denominator and are mutually exclusive. `Both` requires
evidence from both entry points on the same operation. The three percentages may
not sum exactly to the total after rounding.

In the same Sunburst, a covered method leaf is labeled `Steve`, `K8s`, or `Both`
alongside its method. Pale yellow marks method leaves covered through either
entry point; other sectors retain their original colors. Hover shows the covered
operation count in each sector. A static match is not evidence that the test ran.
Without `--scan-tests`, there are no coverage labels, summary, or highlights.

The scanner reads the entire E2E source tree and follows supported test, helper,
and fixture calls in setup, test bodies, and teardown. It uses the same HTTP method
and path matching for manager calls and direct calls to the Harvester API client.
It does not import the scanned modules or connect to a cluster. A resolved route
not in the document is **Out of scope** for exact matching. Steve requests are
considered separately: a standard route must correspond uniquely to a Swagger
operation by group/resource, version, namespace context, collection/item, and
method. Steve's `/v1` is not a Kubernetes resource version. A versionless Steve
route is not projected when the document lists multiple versions of that resource.
A single trailing Steve segment is not projected when Swagger cannot establish
that it denotes a namespace. A projection does not prove which version Steve
serves or that the exact Kubernetes URL was exercised.

Custom subpaths, query-bearing requests, and calls with explicit transport
`params` are not projected as CRUD. An action's server-side effects are not
coverage. Unplaced Steve candidates are reported separately and do not count.
A verified Harvester HTTP call with an
unknown, ambiguous, or unsupported route is an **Unresolved HTTP request**.
Analysis limitations before that boundary (such as unsupported `*args` or
unresolved manager version dispatch) are **Scan diagnostics**. A test may have
both kinds of evidence; a diagnostic alone does not establish a request. Neither
category increases coverage, and their counts are evidence entries, not distinct
operations or runtime requests.

`--scan-report PATH` writes full JSON evidence. Schema version 3 adds
`operation_coverage` (combined count and per-origin breakdown), `steve_projected`
(both templates and evidence), and `steve_unplaced` (safe route and reason).
`matched` and `matched_count` still refer to exact K8s matches, not combined
coverage. `out_of_scope`, `unresolved`, and `scan_diagnostics` retain their v2
meaning. Reported request evidence omits query values, bodies and concrete
namespace/item identifiers.

Fixture parameter analysis supports small literal string lists and tuples from
fixture declarations. The scanner follows route values through resolved fixture
and helper calls, bounded source containers, known keys and slices, unpacking
(including starred targets), known `*args`/`**kwargs` expansions, and small `range`
loops. Both K8s and Steve use these values for all supported methods; the HTTP sink
and route matching rules still apply. The Steve pass can also check bounded,
source-defined manager variants and retain only operations they agree on.

The scanner can also follow a name from a verified HTTP response into an item
URL. It needs a status check tied to that same response and an exact nested
`metadata['name']` lookup. The contract is limited to Native collection `POST`
with a `201` or item `GET` with a `200` and a documented JSON Kubernetes object
with `ObjectMeta`. For Steve, it additionally recognizes ordinary namespaced
Harvester CR collection creates through the stock create handler, not resources
with custom schema handling, actions, or query parameters. This relies on the
standard [Harvester route registration](https://github.com/harvester/harvester/blob/v1.6.1/pkg/server/router.go)
and [Steve create store](https://github.com/rancher/steve/blob/v0.5.6/pkg/stores/proxy/proxy_store.go),
not on assuming that every projected Steve route returns the native response.
Only the item segment is inferred; no actual resource name or response body is
read. Unknown writes and escapes invalidate the proof. A polling loop's first
entry can use a guarded incoming response; reassigning the response does not
carry its status check into later iterations or past the loop.

For a verified item request, the scanner assumes normal valid E2E input for the
final selector only. It can follow string `store` options declared in the E2E
root `pytest_addoption` through fixture requests, `.lower()`, simple string
assembly, and bounded head slices. A direct truthiness assertion or a retained
literal prefix can establish that the selector is not empty. No option value or
configuration file is read. An unknown URL, a potentially empty selector, or
an option substituted into the namespace or resource does not count. The
scanner also follows compatible numeric `strftime` → `strptime` → `strftime`
chains without executing test code.

For cross-test state, the scanner supports bounded same-class dependency graphs
that pass values through class-scoped fixtures.
For supported class-wide indirect parametrization it requires `param=True` and
does not guess the parameter's value. It checks the possible preceding sibling
orders rather than assuming source order, and does not credit predecessor HTTP
calls to the consumer. A shared fixture's teardown can use state written during
the test bodies that used it. Unsupported dependency layouts, dynamic fixture
overrides, unknown mutation and unresolved route values remain unproven. Unmarked
operations may lack static evidence; they are not proof that no test calls them.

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
and separate evidence counts for unresolved HTTP requests and scan diagnostics,
plus a list of resolved operations outside the OpenAPI document.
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
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest api_coverage/test_run.py api_coverage/test_operation_scan.py
python -m flake8 --config=tox.ini api_coverage/run.py api_coverage/operation_scan.py api_coverage/test_run.py api_coverage/test_operation_scan.py
python -m ruff format --check api_coverage/run.py api_coverage/operation_scan.py api_coverage/test_run.py api_coverage/test_operation_scan.py
```

Disabling third-party pytest auto-loading isolates these tests from unrelated
plugins. Existing pytest-html settings in tox.ini may produce configuration
warnings when that plugin is not loaded.