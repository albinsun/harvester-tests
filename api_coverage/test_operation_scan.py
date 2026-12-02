"""Offline regressions for Harvester HTTP call provenance and classification."""

from pathlib import Path
from shutil import copytree
from textwrap import dedent

import pytest

from api_coverage import run
from api_coverage.operation_scan import SYMBOLIC_SEGMENT, _match, scan_tests


WIDGETS = "/apis/example.io/v1/widgets"


def write_source(root, relative, source):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(source).lstrip(), encoding="utf-8")


@pytest.fixture
def source_tree(tmp_path):
    """Independent client and manager sources that must never be imported."""
    write_source(
        tmp_path,
        "apiclient/harvester_api/api.py",
        f"""
        from urllib.parse import urljoin
        from .managers.widgets import Widgets

        raise AssertionError('Do not import scanned source')

        class HarvesterAPI:
            API_VERSION = 'example.io/v1'

            def load_managers(self, version):
                self.widgets = Widgets.for_version(version)(self, version)

            def get_url(self, path):
                return urljoin(self.endpoint, path).format(API_VERSION=self.API_VERSION)

            def _get(self, path):
                return self.session.get(self.get_url(path))

            def _post(self, path, **kwargs):
                return self.session.post(self.get_url(path), **kwargs)

            def list_widgets(self):
                return self._get('{WIDGETS}')
    """,
    )
    write_source(
        tmp_path,
        "apiclient/harvester_api/managers/base.py",
        """
        class BaseManager:
            def __init__(self, api, version):
                self._api = api

            @classmethod
            def for_version(cls, version):
                return cls

            @property
            def api(self):
                return self._api
    """,
    )
    write_source(
        tmp_path,
        "harvester_e2e_tests/conftest.py",
        """
        import pytest
        from harvester_api.api import HarvesterAPI

        @pytest.fixture
        def client():
            return HarvesterAPI('https://unused.invalid')
    """,
    )
    return tmp_path


def operations(paths):
    return run.extract_operations({"openapi": "3.0.0", "paths": paths})


@pytest.mark.parametrize("verb", run.OPENAPI_HTTP_METHODS)
def test_route_uses_shared_fixture_values_after_dependency(source_tree, verb):
    scoped = WIDGETS.replace("/widgets", "/namespaces/{namespace}/widgets")
    item = scoped + "/{name}"
    write_source(
        source_tree,
        "harvester_e2e_tests/test_flow.py",
        f"""
        import pytest

        @pytest.fixture(scope='class')
        def state():
            yield {{'data': {{}}}}

        class TestFlow:
            @pytest.mark.dependency()
            def test_produce(self, state):
                for idx in range(3):
                    state['data'].setdefault('rows', []).append((f'row-{{idx}}', None))

            @pytest.mark.dependency(depends=['TestFlow::test_produce'])
            def test_consume(self, client, state):
                data = state['data']
                (name, _), *data['rows'] = data['rows']
                client.session.{verb}('/apis/example.io/v1/namespaces/project/widgets/' + name)
                client.session.{verb}(f'/v1/harvester/example.io.widgets/project/{{name}}')
        """,
    )
    result = scan_tests(source_tree, operations({item: {verb: {}}}))
    identity = (verb.upper(), item)
    assert result.origin(identity) == "Both"
    assert all(
        entry.test.endswith("::test_consume") and entry.phase == "call"
        for entry in result.matched[identity]
        | set().union(*result.steve[identity].values())
    )


@pytest.mark.parametrize(
    ("scope", "mark", "produce", "sibling"),
    [
        ("function", "dependency(depends=['TestFlow::test_produce'])", "'row'", "pass"),
        ("class", "dependency()", "'row'", "pass"),
        ("class", "dependency(depends=['TestFlow::missing'])", "'row'", "pass"),
        ("class", "dependency(depends=['TestFlow::test_produce'])", "'a/b'", "pass"),
        ("class", "dependency(depends=['TestFlow::test_produce'])", "'a?q=1'", "pass"),
        ("class", "dependency(depends=['TestFlow::test_produce'])", "'..'", "pass"),
        ("class", "dependency(depends=['TestFlow::test_produce'])", "''", "pass"),
        (
            "class",
            "dependency(depends=['TestFlow::test_produce'])",
            "runtime()",
            "pass",
        ),
        (
            "class",
            "dependency(depends=['TestFlow::test_produce'])",
            "'row'",
            "maybe_edit(state[unknown_key()])",
        ),
        (
            "class",
            "dependency(depends=['TestFlow::test_produce'])",
            "'row'",
            "state['rows'] += [runtime()]",
        ),
    ],
)
def test_dependency_route_stays_unmatched_when_shared_value_is_unproven(
    source_tree, scope, mark, produce, sibling
):
    item = "/apis/example.io/v1/namespaces/{namespace}/widgets/{name}"
    write_source(
        source_tree,
        "harvester_e2e_tests/test_flow.py",
        f"""
        import pytest

        @pytest.fixture(scope={scope!r})
        def state():
            return {{'rows': []}}

        class TestFlow:
            @pytest.mark.dependency()
            def test_produce(self, state):
                state['rows'].append({produce})

            @pytest.mark.dependency(depends=['TestFlow::test_produce'])
            def test_sibling(self, state):
                {sibling}

            @pytest.mark.{mark}
            def test_consume(self, client, state):
                name = state['rows'][0]
                client.session.patch(f'/apis/example.io/v1/namespaces/project/widgets/{{name}}')
                client.session.patch(f'/v1/harvester/example.io.widgets/project/{{name}}')
        """,
    )
    result = scan_tests(source_tree, operations({item: {"patch": {}}}))
    assert result.origin(("PATCH", item)) is None


def test_fixture_container_preserves_route_value_in_each_phase(source_tree):
    item = "/apis/example.io/v1/namespaces/{namespace}/widgets/{name}"
    write_source(
        source_tree,
        "harvester_e2e_tests/test_phases.py",
        """
        import pytest

        def request(client, name, method):
            getattr(client.session, method)(f'/apis/example.io/v1/namespaces/test/widgets/{name}')

        @pytest.fixture
        def data(client):
            rows = [('widget',)]
            name, = rows[-1]
            request(client, name, 'get')
            yield {'rows': rows}
            request(client, rows[0][0], 'patch')

        def test_consume(client, data):
            (name,), = data.get('rows')
            args = (client, name)
            request(*args, **{'method': 'put'})
        """,
    )
    result = scan_tests(
        source_tree, operations({item: {v: {} for v in ("get", "put", "patch")}})
    )
    for method, phase in [("GET", "setup"), ("PUT", "call"), ("PATCH", "teardown")]:
        (evidence,) = result.matched[(method, item)]
        assert evidence.phase == phase
        assert evidence.test.endswith("::test_consume")


@pytest.mark.parametrize("cyclic", [False, True])
def test_dependency_graph_requires_all_predecessors(source_tree, cyclic):
    item = "/apis/example.io/v1/namespaces/{namespace}/widgets/{name}"
    first_mark = "depends=['TestFlow::test_extract'], " if cyclic else ""
    write_source(
        source_tree,
        "harvester_e2e_tests/test_flow.py",
        f"""
        import pytest

        @pytest.fixture(scope='class')
        def state():
            return {{}}

        class TestFlow:
            @pytest.mark.dependency({first_mark}name='prepare')
            def test_prepare(self, state):
                state['raw'] = [('widget',)]

            @pytest.mark.dependency(depends=['prepare'])
            def test_extract(self, state):
                (state['name'],), = state['raw']

            @pytest.mark.dependency()
            def test_namespace(self, state):
                state['ns'] = 'project'

            @pytest.mark.dependency(depends=['TestFlow::test_extract', 'TestFlow::test_namespace'])
            def test_consume(self, client, state):
                name, ns = state['name'], state['ns']
                client.session.patch(f'/v1/harvester/example.io.widgets/{{ns}}/{{name}}')
        """,
    )
    result = scan_tests(source_tree, operations({item: {"patch": {}}}))
    assert result.origin(("PATCH", item)) == (None if cyclic else "Steve")


def test_dependency_state_reaches_shared_fixture_teardown(source_tree):
    item = "/apis/example.io/v1/namespaces/{namespace}/widgets/{name}"
    write_source(
        source_tree,
        "harvester_e2e_tests/test_flow.py",
        """
        import pytest
        from harvester_api.api import HarvesterAPI

        @pytest.fixture(scope='class')
        def state():
            client = HarvesterAPI('https://unused.invalid')
            pending = {}
            yield pending
            name = pending['cleanup']
            client.session.options(f'/v1/harvester/example.io.widgets/project/{name}')

        class TestFlow:
            @pytest.mark.dependency()
            def test_initialize(self, state):
                state['seed'] = 'widget'

            @pytest.mark.dependency(depends=['TestFlow::test_initialize'])
            def test_finish(self, state):
                state['cleanup'] = state['seed']
        """,
    )
    result = scan_tests(source_tree, operations({item: {"options": {}}}))
    (evidence,) = set().union(*result.steve[("OPTIONS", item)].values())
    assert evidence.test.endswith("::test_finish")
    assert evidence.phase == "teardown"


@pytest.mark.parametrize(
    ("verb", "route", "other", "target"),
    [
        ("get", "", {}, WIDGETS),
        (
            "get",
            "/project",
            {},
            WIDGETS.replace("/widgets", "/namespaces/{namespace}/widgets"),
        ),
        ("get", "/project/object", {}, "item"),
        ("post", "/project/object", {}, None),
        ("get", "/project/object/status", {}, None),
        ("get", "/project/../object", {}, None),
        ("get", "/project%2Fobject", {}, None),
        ("post", "/project?action=backup", {}, None),
        ("get", "/project", {WIDGETS + "/{name}": {"post": {}}}, None),
        ("get", "/project", {WIDGETS.replace("/v1/", "/v2/"): {"post": {}}}, None),
    ],
)
def test_steve_projection_requires_unique_operation(
    source_tree, verb, route, other, target
):
    write_widgets(source_tree)
    scoped = WIDGETS.replace("/widgets", "/namespaces/{namespace}/widgets")
    item = scoped + "/{name}"
    write_source(
        source_tree,
        "harvester_e2e_tests/test_steve.py",
        f"""
        def test_route(client):
            client._{verb}('/v1/harvester/example.io.widgets{route}')
        """,
    )
    result = scan_tests(
        source_tree,
        operations(
            {
                WIDGETS: {"get": {}},
                scoped: {"get": {}, "post": {}},
                item: {"get": {}},
                **other,
            }
        ),
    )
    expected = (
        {(verb.upper(), item if target == "item" else target)} if target else set()
    )
    assert set(result.steve) == expected
    assert not result.matched
    assert bool(result.unplaced_steve) == (target is None)


def test_backup_restore_projection_uses_real_manager_routes(tmp_path):
    root = Path(__file__).resolve().parents[1]
    client = "apiclient/harvester_api"
    copytree(root / client, tmp_path / client)
    write_source(
        tmp_path,
        "harvester_e2e_tests/test_backup.py",
        """
        from harvester_api.api import HarvesterAPI

        def test_backup_restore():
            client = HarvesterAPI('https://unused.invalid')
            client.backups.get('backup-one')
            client.backups.get()
            client.backups.restore('backup-one', client.backups.RestoreSpec.for_new('new-vm'))
            client.vms.backup('vm-one', 'backup-one')
            client.session.get('apis/harvesterhci.io/v1beta1/namespaces/default/'
                               'virtualmachinebackups/backup-one')

        def test_unproven_namespace(namespace):
            client = HarvesterAPI('https://unused.invalid')
            client.backups.get('backup-one', namespace=namespace)
            client.backups.get('backup-one', namespace='a/b')
            client.backups.get('backup-one', namespace='../..')
            client.backups.get('backup-one', namespace=f'a/b')
        """,
    )
    prefix = "/apis/harvesterhci.io/v1beta1"
    backups = f"{prefix}/namespaces/{{namespace}}/virtualmachinebackups"
    restores = f"{prefix}/namespaces/{{namespace}}/virtualmachinerestores"
    result = scan_tests(
        tmp_path,
        operations(
            {
                backups: {"get": {}, "post": {}},
                backups + "/{name}": {"get": {}},
                f"{prefix}/virtualmachinebackups": {"get": {}},
                restores: {"post": {}},
                "/apis/kubevirt.io/v1/namespaces/{namespace}/virtualmachines/{name}": {
                    "post": {}
                },
            }
        ),
    )
    backup_get = ("GET", backups + "/{name}")
    assert set(result.steve) == {backup_get, ("GET", backups), ("POST", restores)}
    assert set(result.matched) == {backup_get}
    assert result.origin(backup_get) == "Both"
    assert all(
        item.test.endswith("::test_backup_restore")
        for evidence in result.steve_evidence().values()
        for item in evidence
    )
    assert any("action" in reason for _, _, reason in result.unplaced_steve)


def test_steve_projection_does_not_union_manager_variants(source_tree):
    write_source(
        source_tree,
        "apiclient/harvester_api/managers/widgets.py",
        """
        from .base import BaseManager

        class Widgets(BaseManager):
            def get(self):
                return self.api._get('/v1/harvester/example.io.widgets/project')

        class DifferentVariant(Widgets):
            def get(self):
                return self.api._get('/v1/harvester/example.io.widgets')
        """,
    )
    write_source(
        source_tree,
        "harvester_e2e_tests/test_steve_version.py",
        """
        def test_versioned(client):
            client.widgets.get()
        """,
    )
    scoped = WIDGETS.replace("/widgets", "/namespaces/{namespace}/widgets")
    result = scan_tests(
        source_tree, operations({WIDGETS: {"get": {}}, scoped: {"get": {}}})
    )
    assert not result.steve
    assert {reason for _, _, reason in result.unplaced_steve} == {
        "manager variants disagree on operation"
    }


def write_widgets(root, suffix=""):
    write_source(
        root,
        "apiclient/harvester_api/managers/widgets.py",
        dedent("""
        from .base import BaseManager

        class Widgets(BaseManager):
            API_VERSION = 'example.io'
            PATH_fmt = '/apis/{GROUP}/v1/widgets/{name}'

            def get(self, name=''):
                return self.api._get(self.PATH_fmt.format(GROUP=self.API_VERSION, name=name))
    """)
        + suffix,
    )


def test_operation_origins_direct_and_manager_deduplicate(source_tree):
    """Equivalent source calls share one identity, while unrelated code does not count.

    Steps: Scan API and integration sources with direct, manager, and lookalike calls.
    Expected Result: GET is shared; POST is direct only; dead and unrelated calls do not count.
    """
    write_widgets(source_tree)
    write_source(
        source_tree,
        "harvester_e2e_tests/apis/test_collection.py",
        f"""
        def test_direct(client):
            client.list_widgets()
            client._post('{WIDGETS}')
            if False:
                client._get('{WIDGETS}/not-reached')
    """,
    )
    write_source(
        source_tree,
        "harvester_e2e_tests/integrations/test_manager.py",
        f"""
        class Lookalike:
            def _get(self, route):
                pass

        def not_called(client):
            client._get('{WIDGETS}/not-reached')

        def test_manager(client):
            client.widgets.get()
            reference_only = client.widgets.get
            Lookalike()._get('{WIDGETS}/out')
    """,
    )
    result = scan_tests(
        source_tree,
        operations(
            {WIDGETS: {"get": {}, "post": {}}, f"{WIDGETS}/{{name}}": {"get": {}}}
        ),
    )
    assert set(result.matched) == {("GET", WIDGETS), ("POST", WIDGETS)}
    assert {e.test.rsplit("::", 1)[1] for e in result.matched[("GET", WIDGETS)]} == {
        "test_direct",
        "test_manager",
    }
    assert not result.outside


def test_outside_and_unresolved_routes_keep_distinct_proof(source_tree):
    """Resolved endpoint structure is reportable without revealing argument values.

    Steps: Exercise a direct URL, a structural constant, and unknown format fields.
    Expected Result: Safe paths only are reported outside; unknown routes are unresolved.
    """
    write_widgets(source_tree)
    write_source(
        source_tree,
        "harvester_e2e_tests/test_paths.py",
        """
        def test_routes(client, unknown):
            client._get('/apis/batch/v1/namespaces/private-namespace/jobs?token=private-query')
            client.widgets.get()
            client._get('/apis/{group}/v1/widgets')
            client._get(unknown)
            client.widgets.get(unknown)
    """,
    )
    result = scan_tests(source_tree, operations({"/api/v1/services": {"get": {}}}))
    assert set(result.outside) == {
        ("GET", "/apis/batch/v1/namespaces/{namespace}/jobs"),
        ("GET", WIDGETS),
    }
    assert not result.matched
    assert set(result.unresolved) == {("GET", "dynamic request path")}
    assert len(result.unresolved[("GET", "dynamic request path")]) == 3


def test_http_classification_distinguishes_starred_helper_diagnostics(source_tree):
    """A blocked helper call is not itself an unresolved HTTP request.

    Steps: Use a starred payload helper before POSTs and skip a helper with a GET.
    Expected Result: Known POSTs classify, unknown POST stays unresolved, no GET inferred.
    """
    write_source(
        source_tree,
        "harvester_e2e_tests/test_payload.py",
        f"""
        def payload(*parts):
            return {{'parts': parts}}

        def maybe_get(client, *parts):
            client._get('{WIDGETS}')

        def test_payload(client, parts, unknown_path):
            data = payload(*parts)
            client._post('{WIDGETS}', json=data)
            client._post('{WIDGETS}/other', json=data)
            client._post(unknown_path, json=data)
            maybe_get(client, *parts)
    """,
    )
    result = scan_tests(source_tree, operations({WIDGETS: {"get": {}, "post": {}}}))
    assert set(result.matched) == {("POST", WIDGETS)}
    assert set(result.outside) == {("POST", f"{WIDGETS}/{{name}}")}
    assert set(result.unresolved) == {("POST", "dynamic request path")}
    assert len(result.unresolved[("POST", "dynamic request path")]) == 1
    diagnostics = result.scan_diagnostics[("dynamic positional arguments",)]
    assert {e.chain[-1].line for e in diagnostics} == {8, 12}


@pytest.mark.parametrize("override", [False, True])
def test_version_dispatch_checks_inherited_route_dependencies(source_tree, override):
    """A shared method alone is insufficient if a subclass changes its route.

    Steps: Scan variants sharing get with and without a PATH_fmt override.
    Expected Result: Only the shared, unchanged dependency chain contributes coverage.
    """
    body = "PATH_fmt = '/apis/other.io/v1/widgets/{name}'" if override else "pass"
    write_widgets(source_tree, f"\nclass Variant(Widgets):\n    {body}\n")
    write_source(
        source_tree,
        "harvester_e2e_tests/test_version.py",
        """
        def test_version(client):
            client.widgets.get()
    """,
    )
    result = scan_tests(source_tree, operations({WIDGETS: {"get": {}}}))
    assert set(result.matched) == (set() if override else {("GET", WIDGETS)})
    assert bool(result.scan_diagnostics.get(("manager version dispatch",))) is override
    assert not result.unresolved
    assert not result.outside


def test_parametrized_fixtures_isolate_phases_and_respect_overrides(source_tree):
    """Each literal fixture scenario follows its own setup, call and teardown.

    Steps: Indirectly select two fixtures and replace their selector in another test.
    Expected Result: Both scenarios contribute evidence, but not the replaced fixture.
    """
    write_widgets(source_tree)
    write_source(
        source_tree,
        "harvester_e2e_tests/test_fixture.py",
        f"""
        import pytest

        @pytest.fixture
        def left(client):
            client._get('{WIDGETS}')
            yield '{WIDGETS}/left'
            client._post('{WIDGETS}')

        @pytest.fixture
        def right(client):
            client._get('{WIDGETS}')
            yield '{WIDGETS}/right'
            client._post('{WIDGETS}')

        @pytest.fixture(params=['left', 'right'])
        def resource(request):
            return request.getfixturevalue(request.param)

        def test_scenarios(client, resource):
            client._get(resource)

        @pytest.mark.parametrize('resource', ['literal'])
        def test_override(resource):
            pass
    """,
    )
    item = f"{WIDGETS}/{{name}}"
    result = scan_tests(
        source_tree, operations({WIDGETS: {"get": {}, "post": {}}, item: {"get": {}}})
    )
    assert result.test_count == 2
    for identity, phase, count in (
        (("GET", WIDGETS), "setup", 2),
        (("GET", item), "call", 1),
        (("POST", WIDGETS), "teardown", 2),
    ):
        entries = result.matched[identity]
        assert len(entries) == count
        assert {(e.test.rsplit("::", 1)[1], e.phase) for e in entries} == {
            ("test_scenarios", phase)
        }
    assert ("fixture overrides via parametrize",) in result.scan_diagnostics
    assert not result.unresolved


def test_symbolic_route_match_is_ambiguous_with_literal_competitor():
    """An unknown segment value cannot disambiguate a more specific literal path.

    Steps: Compare a symbolic name against both a named endpoint and a literal selector.
    Expected Result: No hit until the concrete value selects a unique endpoint.
    """
    item = ("GET", f"{WIDGETS}/{{name}}")
    fixed = ("GET", f"{WIDGETS}/fixed")
    assert _match("GET", f"{WIDGETS}/{SYMBOLIC_SEGMENT}", {item, fixed}) == (None, True)
    assert _match("GET", fixed[1], {item, fixed}) == (fixed, False)


def test_repository_scan_image_upload_and_direct_helpers():
    """Real source chains exercise the manager and direct API branches of the scanner.

    Steps: Scan the local sources and repository OpenAPI document without imports.
    Expected Result: Collection POST matches, while upload, jobs and Pods are outside.
    """
    root = Path(__file__).resolve().parents[1]
    spec = run.read_openapi(str(Path(run.__file__).with_name("swagger.json")))
    result = scan_tests(root, run.extract_operations(spec))
    collection = (
        "/apis/harvesterhci.io/v1beta1/namespaces/{namespace}/virtualmachineimages"
    )
    upload = "/v1/harvester/harvesterhci.io.virtualmachineimages/{ns}/{uid}"
    image_matches = result.matched[("POST", collection)]
    image_uploads = result.outside[("POST", upload)]
    performance = {e.test for e in image_matches if "processing_performance" in e.test}
    assert performance and performance <= {e.test for e in image_uploads}
    assert ("GET", "/apis/storage.k8s.io/v1/storageclasses") in result.outside
    assert all("{SC_API}" not in path for _, path in result.outside)
    hosts = result.outside[("GET", "/v1/harvester/nodes")]
    assert any("apis/test_hosts.py::" in e.test for e in hosts)
    jobs = result.outside[("GET", "/apis/batch/v1/namespaces/{namespace}/jobs")]
    assert any("test_4_vm_host_cpu_pinning.py::" in e.test for e in jobs)
    assert any(path.startswith("/v1/pods/") for _, path in result.outside)
    prefix = "/apis/harvesterhci.io/v1beta1/namespaces/{namespace}"
    backup_evidence = result.steve[("GET", f"{prefix}/virtualmachinebackups/{{name}}")]
    restore_evidence = result.steve[("POST", f"{prefix}/virtualmachinerestores")]
    assert any(
        "test_upgrade.py::" in e.test for rows in backup_evidence.values() for e in rows
    )
    assert any(
        e.test.endswith("::test_restore_with_new_vm")
        for rows in restore_evidence.values()
        for e in rows
    )
    backup_item = f"{prefix}/virtualmachinebackups/{{name}}"
    steve_path = (
        "/v1/harvester/harvesterhci.io.virtualmachinebackups/{namespace}/{name}"
    )
    terminal_file = "apiclient/harvester_api/api.py"
    terminal = (root / terminal_file).read_text(encoding="utf-8").splitlines()
    for method, names in (
        (
            "DELETE",
            {f"test_delete_{part}_backup" for part in ("first", "last", "middle")},
        ),
        ("PUT", {"test_update_backup_by_yaml"}),
    ):
        assert result.origin((method, backup_item)) in {"Steve", "Both"}
        candidates = result.steve[(method, backup_item)][steve_path]
        matching = [e for e in candidates if e.test.rsplit("::", 1)[-1] in names]
        assert {e.test.rsplit("::", 1)[-1] for e in matching} == names
        assert all(
            e.phase == "call" and e.chain[-1].file == terminal_file for e in matching
        )
        assert all(
            f"session.{method.lower()}(" in terminal[e.chain[-1].line - 1]
            for e in matching
        )
        recovered = {(e.test, e.phase, e.chain) for e in matching}
        unresolved = result.unresolved.get((method, "dynamic request path"), ())
        assert not recovered & {(e.test, e.phase, e.chain) for e in unresolved}


def test_storage_network_setup_distinguishes_helper_and_http_evidence():
    """Storage Network setup separates a resolved payload helper from HTTP evidence.

    Steps: Scan the actual fixture and retrieve its VLAN config related entries.
    Expected Result: Payload helper is not HTTP evidence, POST unresolved, GET outside.
    """
    root = Path(__file__).resolve().parents[1]
    spec = run.read_openapi(str(Path(run.__file__).with_name("swagger.json")))
    result = scan_tests(root, run.extract_operations(spec))
    test = (
        "harvester_e2e_tests/integrations/test_0_storage_network.py"
        "::test_enable_storage_network"
    )
    manager = "apiclient/harvester_api/managers/clusternetworks.py"
    manager_lines = (root / manager).read_text(encoding="utf-8").splitlines()

    def setup_contains(evidence, source):
        return (
            evidence.test == test
            and evidence.phase == "setup"
            and any(
                site.file == manager and source in manager_lines[site.line - 1]
                for site in evidence.chain
            )
        )

    helper = "self.create_config_data("
    assert not any(
        setup_contains(e, helper)
        for e in result.scan_diagnostics[("dynamic positional arguments",)]
    )
    assert not any(
        setup_contains(e, helper) for rows in result.unresolved.values() for e in rows
    )
    assert any(
        setup_contains(e, "self._create(path, json=data, raw=raw)")
        and e.chain[-1].file == "apiclient/harvester_api/api.py"
        for e in result.unresolved[("POST", "dynamic request path")]
    )
    vlanconfigs = "/apis/network.harvesterhci.io/v1beta1/vlanconfigs"
    assert any(
        setup_contains(e, "self._get(path, raw=raw)")
        for e in result.outside[("GET", vlanconfigs)]
    )
    assert not any(
        method == "POST" and path.startswith(vlanconfigs)
        for method, path in result.outside
    )
