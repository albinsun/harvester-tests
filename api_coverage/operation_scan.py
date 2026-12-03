"""Bounded, source-only analysis of pytest calls to the Harvester API client."""

import ast
import hashlib
import re
import string
import tokenize
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from dataclasses import field as dataclass_field
from datetime import datetime
from pathlib import Path


UNKNOWN = object()
BASE_URL = object()
SESSION = object()
SYMBOLIC_SEGMENT = "\x00segment\x00"
RESPONSE_NAME = "\x00response-name\x00"
OPTION_TEXT = "\x00option-text\x00"
OPTION_NONEMPTY = "\x00option-nonempty\x00"
ITEM_MARKERS = (RESPONSE_NAME, OPTION_TEXT, OPTION_NONEMPTY)
NUMERIC_DATE_FORMAT = re.compile(r"(?:[A-Za-z0-9_.~-]|%[YymdHMSf])+")
RESPONSE_GUARDS = object()
PARTIAL_RETURN = object()
PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
SEGMENT = re.compile(r"[A-Za-z0-9_.~-]+")
VERBS = frozenset("get post put patch delete head options trace".split())
VALUE_LIMIT = 32
TEXT_LIMIT = 4096
DEPENDENCY_LIMIT = 8
ORIGINS = ("Steve", "K8s", "Both")
API = "harvester_api.api.HarvesterAPI"
MANAGER = "harvester_api.managers.base.BaseManager"

# Match the real adapter's behavior, not a third-party method named _delegate.
# Normalizing the AST ignores whitespace and quote styles, not behavior changes.
DELEGATE = ast.dump(
    ast.parse("""
def _delegate(self, meth, path, *, raw=False, **kwargs):
    func = getattr(self.api, meth)
    resp = func(path, **kwargs)
    if raw:
        return resp
    try:
        if "json" in resp.headers.get('Content-Type', ""):
            rval = resp.json()
        else:
            rval = resp.text
        return resp.status_code, rval
    except json.decoder.JSONDecodeError as e:
        return resp.status_code, dict(error=e, response=resp)
""").body[0]
)

# Harvester's schema registrations that customize these CR resource handlers.
# Only ordinary harvesterhci.io collection creates use the stock Steve contract.
STEVE_CUSTOM_RESOURCES = frozenset(
    {
        "keypairs",
        "upgradelogs",
        "virtualmachineimages",
        "virtualmachinetemplates",
        "virtualmachinetemplateversions",
    }
)


class ScanError(ValueError):
    """The scan could not produce a consistent result."""


class FixtureChoice(Exception):
    """A reachable fixture needs a separate analysis for each literal parameter."""


@dataclass(frozen=True, order=True)
class Site:
    file: str
    line: int


@dataclass(frozen=True, order=True)
class Evidence:
    test: str
    phase: str
    chain: tuple
    templates: tuple = ()


@dataclass
class ScanResult:
    matched: dict
    outside: dict
    unresolved: dict
    scan_diagnostics: dict
    source_digest: str
    test_count: int
    total: int
    steve: dict = dataclass_field(default_factory=dict)
    unplaced_steve: dict = dataclass_field(default_factory=dict)

    def empty_case(self):
        return replace(
            self,
            matched=defaultdict(set),
            outside=defaultdict(set),
            unresolved=defaultdict(set),
            scan_diagnostics=defaultdict(set),
            steve={},
            unplaced_steve={},
        )

    def merge_case(self, case):
        for field in (
            "matched",
            "outside",
            "unresolved",
            "scan_diagnostics",
            "unplaced_steve",
        ):
            dst = getattr(self, field)
            for key, items in getattr(case, field).items():
                dst.setdefault(key, set()).update(items)
        for (method, path, raw), items in case.steve_evidence().items():
            self.steve.setdefault((method, path), {}).setdefault(raw, set()).update(
                items
            )

    def origin(self, identity):
        if identity in self.matched:
            return "Both" if identity in self.steve else "K8s"
        return "Steve" if identity in self.steve else None

    @property
    def operation_coverage(self):
        identities = self.matched.keys() | self.steve.keys()
        counts = Counter(self.origin(key) for key in identities)
        return {
            "covered_count": len(identities),
            "operation_count": self.total,
            "percent": 100 * len(identities) / self.total,
            "origins": {
                origin: {
                    "count": counts[origin],
                    "percent": 100 * counts[origin] / self.total,
                }
                for origin in ORIGINS
            },
        }

    @property
    def summary(self):
        coverage = self.operation_coverage
        rates = "/".join(
            f"{row['percent']:.1f}%" for row in coverage["origins"].values()
        )
        return (
            f"Static operation coverage: {coverage['percent']:.1f}% "
            f"({coverage['covered_count']}/{self.total}) (Steve/K8s/Both: {rates})"
        )

    def report(self, spec_digest):
        def rows(entries, key_names):
            return [
                dict(
                    zip(key_names, key),
                    evidence=[asdict(item) for item in sorted(values)],
                )
                for key, values in sorted(entries.items())
            ]

        return {
            "schema_version": 3,
            "mode": "static",
            "source_sha256": self.source_digest,
            "openapi_sha256": spec_digest,
            "tests_analyzed": self.test_count,
            "matched_count": len(self.matched),
            "operation_count": self.total,
            "matched": rows(self.matched, ("method", "path")),
            "out_of_scope": rows(self.outside, ("method", "path")),
            "unresolved": rows(self.unresolved, ("method", "reason")),
            "scan_diagnostics": rows(self.scan_diagnostics, ("reason",)),
            "operation_coverage": self.operation_coverage,
            "steve_projected": rows(
                self.steve_evidence(), ("method", "path", "steve_path")
            ),
            "steve_unplaced": rows(
                self.unplaced_steve, ("method", "steve_path", "reason")
            ),
        }

    def steve_evidence(self):
        return {
            (*identity, path): evidence
            for identity, routes in self.steve.items()
            for path, evidence in routes.items()
        }


@dataclass(frozen=True)
class Text:
    value: str
    templates: tuple = ()
    masked: str = ""
    api_version: bool = False
    route_safe: bool = True
    assembled: bool = False
    date_format: str = ""


@dataclass(frozen=True)
class Symbol:
    name: str


@dataclass(frozen=True)
class Instance:
    name: str
    versioned: bool = False


@dataclass
class Function:
    module: str
    node: ast.AST
    receiver: object = None
    closure: dict = None


@dataclass(frozen=True)
class Builtin:
    name: str
    receiver: object = None


@dataclass(frozen=True)
class Choices:
    values: tuple


@dataclass(eq=False)
class Container:
    values: object
    valid: bool = True


@dataclass(eq=False)
class Response:
    status: int
    site: Site
    valid: bool = True


@dataclass(frozen=True)
class ResponseField:
    response: Response
    field: str


@dataclass(frozen=True)
class StatusCheck:
    response: Response
    equal: bool


def response_value(value):
    return isinstance(value, (Response, ResponseField, StatusCheck)) or (
        isinstance(value, Text) and RESPONSE_NAME in value.value
    )


@dataclass(frozen=True)
class Dependency:
    depends: tuple = ()
    scope: str = "module"
    same_param: bool = False
    name: str = None


@dataclass
class SharedState:
    values: dict = dataclass_field(default_factory=dict)
    deferred: list = dataclass_field(default_factory=list)


def dependency_prefixes(graph, consumer):
    """List legal predecessor orders; abandon a graph beyond the analysis budget."""
    if len(graph) > DEPENDENCY_LIMIT:
        return ()
    ready = set()
    for _ in graph:
        ready.update(node for node, required in graph.items() if required <= ready)
    if len(ready) != len(graph):
        return ()
    pending = [((), frozenset())]
    prefixes = []
    for _ in range(VALUE_LIMIT * 2):
        if not pending:
            return prefixes
        prefix, visited = pending.pop()
        if graph[consumer] <= visited:
            prefixes.append(prefix)
        for node, required in graph.items():
            if node is not consumer and node not in visited and required <= visited:
                pending.append((prefix + (node,), visited | {node}))
    return () if pending else prefixes


def container_keys(values):
    """Use only immutable, known keys in source container operations."""
    return [
        value.value
        if isinstance(value, Text) and "\0" not in value.value
        else value
        if type(value) is int
        else UNKNOWN
        for value in values
    ]


def sequence(value):
    if isinstance(value, tuple):
        return value
    if isinstance(value, Container) and value.valid and isinstance(value.values, list):
        return tuple(value.values)
    return None


def known_truth(value):
    if isinstance(value, Text):
        if value.value == OPTION_TEXT:
            return UNKNOWN
        return bool(value.value)
    if isinstance(value, Container) and value.valid:
        return bool(value.values)
    if isinstance(value, (bool, int, tuple)) or value is None:
        return bool(value)
    return UNKNOWN


def _symbolic_part(part):
    markers = (SYMBOLIC_SEGMENT, *ITEM_MARKERS)
    if not any(marker in part for marker in markers):
        return False
    for marker in markers:
        part = part.replace(marker, "x")
    return bool(SEGMENT.fullmatch(part))


def _option_text(value):
    return OPTION_TEXT in value or OPTION_NONEMPTY in value


def _item_text(value):
    return any(marker in value for marker in ITEM_MARKERS)


def _nonempty_item(value):
    return value.replace(OPTION_TEXT, "") not in {"", ".", ".."}


def _parts(path):
    return path.strip("/").split("/")


def _match(method, route, identities):
    """Match one complete path by method, preferring literals over placeholders."""
    parts = _parts(route)
    possible = []
    for candidate_method, path in identities:
        expected = _parts(path)
        if candidate_method != method or len(expected) != len(parts):
            continue
        if all(
            PLACEHOLDER.fullmatch(want) or _symbolic_part(got) or want == got
            for want, got in zip(expected, parts)
        ):
            definite = all(
                PLACEHOLDER.fullmatch(want) or want == got
                for want, got in zip(expected, parts)
            )
            possible.append(
                (sum(not PLACEHOLDER.fullmatch(p) for p in expected), path, definite)
            )
    if not possible:
        return None, False
    best = max(score for score, _, _ in possible)
    paths = [(path, definite) for score, path, definite in possible if score == best]
    return (
        ((method, paths[0][0]), False)
        if len(paths) == 1 and paths[0][1]
        else (None, True)
    )


def _steve_index(operations):
    index = defaultdict(list)
    for op in operations:
        _, group, _, _, resource, _ = op.parts
        token = resource if group == "_" else f"{group}.{resource}"
        index[token].append(op)
    return index


def _steve_match(method, text, index, has_params):
    """Project a standard Steve route onto a uniquely documented operation shape."""
    path = text.value
    parts = path.lstrip("/").split("/") if not path.startswith("//") else []
    if parts[:2] == ["v1", "harvester"]:
        offset = 2
    elif parts[:1] == ["v1"]:
        offset = 1
    else:
        return None
    if len(parts) <= offset:
        return None
    token = re.split(r"[?#]", parts[offset], maxsplit=1)[0]
    ops = index.get(token)
    safe = "/" + "/".join(parts[:offset] + [token])
    tail_start = offset + 1
    tail = parts[tail_start:]
    if not ops:
        return None
    if has_params or "?" in path or "#" in path:
        return None, safe, "query or action not projected"
    if not text.route_safe:
        return None, safe, "unproven Steve path substitutions"
    if len(tail) == 2 and tail[-1] == "" and text.masked.endswith("/"):
        tail.pop()
    if _item_text(path) and (
        len(tail) != 2
        or _item_text(token)
        or _item_text(tail[0])
        or not _item_text(tail[-1])
        or not _nonempty_item(tail[-1])
        or (_option_text(path) and not SEGMENT.fullmatch(tail[0]))
    ):
        return None, safe, "dynamic name without a definite item selector"
    if len(tail) > 2 or not all(
        part not in (".", "..") and (SEGMENT.fullmatch(part) or _symbolic_part(part))
        for part in tail
    ):
        return None, safe, "unsupported Steve route shape"

    namespaced = any(op.parts[3] != "_" for op in ops)
    unscoped_item = any(op.parts[3] == "_" and op.parts[5] != "_" for op in ops)
    shapes = ((), ("{namespace}",), ("{namespace}", "{name}"))
    if len(tail) == 1 and (not namespaced or unscoped_item):
        return None, safe + "/{segment}", "ambiguous Steve namespace or item"
    safe += "".join("/" + part for part in shapes[len(tail)])
    if len({op.parts[2] for op in ops}) != 1:
        return None, safe, "ambiguous Swagger version"
    targets = [
        (op.method, op.path)
        for op in ops
        if op.method == method
        and (op.parts[3] != "_") == bool(tail)
        and (op.parts[5] != "_") == (len(tail) == 2)
    ]
    if len(targets) != 1:
        return None, safe, "no unique Swagger operation"
    return targets[0], safe, ""


def _route_insertion(value, allow_suffix=False):
    return value.route_safe and (
        value.value == ""
        or SEGMENT.fullmatch(value.value)
        or _symbolic_part(value.value)
        or (
            allow_suffix
            and value.assembled
            and value.value.startswith("/")
            and (
                value.value == "/"
                or SEGMENT.fullmatch(value.value[1:])
                or _symbolic_part(value.value[1:])
            )
        )
    )


def _format(text, args, kwargs, projection=False):
    """Interpret simple positional/keyword formatting without executing Python code."""
    if projection and None in kwargs:
        return UNKNOWN
    if text.masked and not args and set(kwargs) == {"API_VERSION"}:
        version = kwargs["API_VERSION"]
        if not isinstance(version, Text):
            return UNKNOWN
        value = text.value.replace("{API_VERSION}", version.value)
        if "{" in value or "}" in value:
            return UNKNOWN
        return Text(
            value,
            text.templates,
            text.masked.replace("{API_VERSION}", version.value),
            route_safe=text.route_safe,
            assembled=text.assembled,
        )
    if _option_text(text.value):
        return UNKNOWN
    output = []
    masked = []
    auto = 0
    origins = set(text.templates)
    route_safe = text.route_safe
    try:
        parts = list(string.Formatter().parse(text.value))
        for i, (literal, field, spec, conversion) in enumerate(parts):
            output.append(literal)
            masked.append(literal)
            if field is None:
                continue
            if spec or conversion or not re.fullmatch(r"\w*", field):
                return UNKNOWN
            if not field or field.isdecimal():
                value = args[int(field) if field else auto]
                auto += not field
            else:
                value = kwargs.get(field, UNKNOWN)
            suffix = i > 0 and i == len(parts) - 1 and not literal
            if isinstance(value, Text):
                replacement = value.value
                if (
                    "?" in replacement
                    or "#" in replacement
                    or (
                        _option_text(replacement)
                        and not _route_insertion(value, suffix)
                    )
                ):
                    return UNKNOWN
                origins.update(value.templates)
                if projection:
                    # Permit an explicitly assembled optional item appended after a namespace.
                    route_safe = route_safe and _route_insertion(value, suffix)
            else:
                return UNKNOWN
            output.append(replacement)
            key = field if field.isidentifier() else "value"
            assembled_suffix = (
                suffix
                and value.assembled
                and replacement.startswith("/")
                and _route_insertion(value, allow_suffix=True)
            )
            if assembled_suffix and replacement == "/":
                masked.append("/")
            elif replacement and text.templates and not value.api_version:
                masked.append(("/" if assembled_suffix else "") + "{" + key + "}")
            else:
                masked.append(replacement)
    except (ValueError, IndexError):
        return UNKNOWN
    value = "".join(output)
    if len(value) > TEXT_LIMIT:
        return UNKNOWN
    return Text(
        value,
        tuple(sorted(origins)),
        "".join(masked) if text.templates else "",
        route_safe=route_safe,
        assembled=projection,
    )


class Scanner:
    """Index source symbols and interpret a bounded subset of reachable statements."""

    def __init__(self, root, operations, *, projection=False):
        self.root = Path(root)
        self.projection = projection
        self.steve_index = _steve_index(operations) if projection else {}
        self.identities = {(op.method, op.path) for op in operations}
        self.response_statuses = {
            (op.method, op.path): op.named_json_status
            for op in operations
            if op.named_json_status
        }
        self.response_steve_index = (
            self.steve_index if projection else _steve_index(operations)
        )
        if not self.identities:
            raise ScanError("Static scan requires at least one OpenAPI operation")
        self.modules = {}
        self.files = {}
        self.names = {}
        self.classes = {}
        self.plugins = {}
        self.digest = hashlib.sha256()
        self.result = ScanResult(
            matched=defaultdict(set),
            outside=defaultdict(set),
            unresolved=defaultdict(set),
            scan_diagnostics=defaultdict(set),
            source_digest="",
            test_count=0,
            total=len(self.identities),
        )
        for folder, strip in (
            ("harvester_e2e_tests", 0),
            ("apiclient/harvester_api", 1),
        ):
            directory = self.root / folder
            if not directory.is_dir():
                raise ScanError(f"Static scan source directory missing: {folder}")
            for path in sorted(directory.rglob("*.py")):
                self.index(path, strip)

    def index(self, path, strip):
        relative = path.relative_to(self.root)
        parts = relative.with_suffix("").parts[strip:]
        module = ".".join(parts[:-1] if path.stem == "__init__" else parts)
        try:
            with tokenize.open(path) as stream:
                source = stream.read()
            tree = ast.parse(source, filename=relative.as_posix())
        except (OSError, UnicodeError, SyntaxError) as exc:
            raise ScanError(
                f"Cannot parse scan source {relative}: {type(exc).__name__}"
            ) from exc
        self.digest.update(
            relative.as_posix().encode() + b"\0" + source.encode() + b"\0"
        )
        self.files[module] = relative.as_posix()
        self.modules[module] = tree
        self.names[module] = names = {}
        self.plugins[module] = plugins = []
        package = module if path.stem == "__init__" else module.rpartition(".")[0]
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    first = alias.name.split(".")[0]
                    names[alias.asname or first] = Symbol(
                        alias.name if alias.asname else first
                    )
            elif isinstance(stmt, ast.ImportFrom):
                prefix = package.split(".")[: len(package.split(".")) - stmt.level + 1]
                parent = (
                    ".".join(prefix + ([stmt.module] if stmt.module else []))
                    if stmt.level
                    else stmt.module
                )
                for alias in stmt.names:
                    names[alias.asname or alias.name] = Symbol(f"{parent}.{alias.name}")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names[stmt.name] = Function(module, stmt)
            elif isinstance(stmt, ast.ClassDef):
                qualified = f"{module}.{stmt.name}"
                names[stmt.name] = Symbol(qualified)
                self.classes[qualified] = (module, stmt)
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if not isinstance(target, ast.Name):
                        continue
                    names[target.id] = stmt.value
                    if target.id == "pytest_plugins" and isinstance(
                        stmt.value, (ast.List, ast.Tuple)
                    ):
                        plugins.extend(
                            value.value
                            for value in stmt.value.elts
                            if isinstance(value, ast.Constant)
                            and isinstance(value.value, str)
                        )

    def site(self, module, node):
        return Site(self.files[module], node.lineno)

    def symbol(self, value, seen=()):
        if (
            not isinstance(value, Symbol)
            or value.name in seen
            or value.name in self.classes
        ):
            return value
        module, _, attr = value.name.rpartition(".")
        found = self.names.get(module, {}).get(attr, value)
        if found is value:
            return found
        if isinstance(found, ast.Constant):
            return self.constant(found)
        return self.symbol(found, seen + (value.name,))

    @staticmethod
    def constant(node):
        if isinstance(node.value, str):
            return UNKNOWN if "\0" in node.value else Text(node.value)
        return node.value

    def global_name(self, module, name):
        value = self.names[module].get(name, UNKNOWN)
        if isinstance(value, ast.Constant):
            return self.constant(value)
        return self.symbol(value) if not isinstance(value, ast.AST) else UNKNOWN

    def bases(self, name):
        module, cls = self.classes[name]
        for base in cls.bases:
            value = self.reference(base, module)
            if isinstance(value, Symbol) and value.name in self.classes:
                yield value.name

    def subclass(self, name, parent, seen=()):
        return name == parent or (
            name not in seen
            and any(
                self.subclass(base, parent, seen + (name,)) for base in self.bases(name)
            )
        )

    def reference(self, node, module):
        if isinstance(node, ast.Name):
            return self.global_name(module, node.id)
        if isinstance(node, ast.Attribute):
            parent = self.reference(node.value, module)
            if isinstance(parent, Symbol):
                return self.symbol(Symbol(f"{parent.name}.{node.attr}"))
        return UNKNOWN

    def member(self, receiver, attr, seen=()):
        name = receiver.name
        if name in seen:
            return UNKNOWN
        module, cls = self.classes[name]
        for stmt in reversed(cls.body):
            if isinstance(stmt, ast.FunctionDef) and stmt.name == attr:
                return Function(module, stmt, receiver)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = (
                    stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                )
                if any(isinstance(t, ast.Name) and t.id == attr for t in targets):
                    if self.projection and isinstance(stmt.value, ast.Name):
                        value = self.global_name(module, stmt.value.id)
                        if self.model_class(value):
                            return value
                    if not isinstance(stmt.value, ast.Constant):
                        return UNKNOWN
                    value = self.constant(stmt.value)
                    if attr == "API_VERSION" and isinstance(value, Text):
                        return Text(
                            value.value, (self.site(module, stmt),), api_version=True
                        )
                    if isinstance(value, Text) and (
                        attr.endswith("_fmt") or "/" in value.value
                    ):
                        return Text(value.value, (self.site(module, stmt),))
                    return value
        for base in self.bases(name):
            result = self.member(Instance(base), attr, seen + (name,))
            if result is not UNKNOWN:
                if isinstance(result, Function):
                    result.receiver = receiver
                return result
        return UNKNOWN

    def manager_bindings(self):
        function = self.member(Instance(API), "load_managers")
        if not isinstance(function, Function):
            raise ScanError("Cannot find HarvesterAPI manager bindings")
        bindings = {}
        for stmt in function.node.body:
            if not isinstance(stmt, ast.Assign) or not isinstance(stmt.value, ast.Call):
                continue
            factory = stmt.value.func
            versioned = (
                isinstance(factory, ast.Call)
                and isinstance(factory.func, ast.Attribute)
                and factory.func.attr == "for_version"
            )
            ref = factory.func.value if versioned else factory
            cls = self.reference(ref, function.module)
            if not isinstance(cls, Symbol) or cls.name not in self.classes:
                continue
            if not self.subclass(cls.name, MANAGER):
                continue
            for target in stmt.targets:
                if isinstance(target, ast.Attribute) and isinstance(
                    target.value, ast.Name
                ):
                    if target.value.id == "self":
                        bindings[target.attr] = Instance(cls.name, versioned)
        return bindings

    def fixture_info(self, function):
        for decorator in function.node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if self.reference(target, function.module) == Symbol("pytest.fixture"):
                info = {
                    kw.arg: self.constant(kw.value)
                    for kw in getattr(decorator, "keywords", [])
                    if isinstance(kw.value, ast.Constant)
                }
                for kw in getattr(decorator, "keywords", []):
                    if kw.arg == "params":
                        info["params"] = self.literal_params(kw.value)
                return info
        return None

    @staticmethod
    def literal_params(value):
        if isinstance(value, (ast.List, ast.Tuple)) and all(
            isinstance(item, ast.Constant) and isinstance(item.value, str)
            for item in value.elts
        ):
            return tuple(dict.fromkeys(item.value for item in value.elts))
        return None

    def fixture_registry(self, module, cls):
        visible = []
        names = module.split(".")
        for i in range(1, len(names)):
            candidate = ".".join(names[:i] + ["conftest"])
            if candidate in self.modules:
                visible.append(candidate)
        visible.append(module)
        fixtures = {}
        visited = set()

        def visit(name):
            if name in visited or name not in self.modules:
                return
            visited.add(name)
            for plugin in self.plugins[name]:
                visit(plugin)
            for raw in self.names[name].values():
                function = self.symbol(raw)
                if isinstance(function, Function):
                    register(function)

        def register(function):
            info = self.fixture_info(function)
            if info is not None:
                alias = info.get("name", Text(function.node.name))
                if isinstance(alias, Text):
                    fixtures[alias.value] = function, info

        for name in visible:
            visit(name)
        if cls is not None:
            receiver = Instance(f"{module}.{cls.name}")
            for stmt in cls.body:
                if isinstance(stmt, ast.FunctionDef):
                    register(Function(module, stmt, receiver))
        return fixtures

    def scan(self):
        if API not in self.classes or MANAGER not in self.classes:
            raise ScanError("Cannot find HarvesterAPI or BaseManager sources")
        self.managers = self.manager_bindings()
        self.string_options = self.pytest_string_options()
        self.variants = {
            item.name: tuple(
                name for name in sorted(self.classes) if self.subclass(name, item.name)
            )
            for item in self.managers.values()
            if item.versioned
        }
        self.version_members = {}
        self.method_owners = {
            stmt: name
            for name, (_, cls) in self.classes.items()
            for stmt in cls.body
            if isinstance(stmt, ast.FunctionDef)
        }
        self.delegate = next(
            (
                node
                for node, owner in self.method_owners.items()
                if owner == MANAGER
                and node.name == "_delegate"
                and ast.dump(node) == DELEGATE
            ),
            None,
        )
        for module, tree in sorted(self.modules.items()):
            root = Path(self.files[module])
            if root.parts[0] != "harvester_e2e_tests" or not (
                root.name.startswith("test_") or root.name.endswith("_test.py")
            ):
                continue
            for stmt in tree.body:
                if isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
                    if any(
                        isinstance(item, ast.FunctionDef)
                        and item.name in ("__init__", "__new__")
                        for item in stmt.body
                    ):
                        continue
                    for method in stmt.body:
                        self.test(module, method, stmt)
                else:
                    self.test(module, stmt)
        self.result.source_digest = self.digest.hexdigest()
        self.validate()
        return self.result

    def pytest_string_options(self):
        """Use root conftest declarations only; never read active option values."""
        hook = self.names.get("harvester_e2e_tests.conftest", {}).get(
            "pytest_addoption"
        )
        if not isinstance(hook, Function) or not hook.node.args.args:
            return set()
        parser = hook.node.args.args[0].arg
        declarations = defaultdict(list)
        nodes = list(ast.walk(hook.node))
        if any(
            isinstance(n, ast.Name)
            and n.id == parser
            and not isinstance(n.ctx, ast.Load)
            for n in nodes
        ):
            return set()
        for node in nodes:
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "addoption"
            ):
                continue
            direct = (
                isinstance(node.func.value, ast.Name) and node.func.value.id == parser
            )
            if direct and not all(
                isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                for arg in node.args
            ):
                return set()
            unconditional = any(
                isinstance(stmt, ast.Expr) and stmt.value is node
                for stmt in hook.node.body
            )
            keywords = {kw.arg: kw.value for kw in node.keywords}
            action = keywords.get("action", ast.Constant(value="store"))
            kind = keywords.get("type")
            supported = (
                direct
                and unconditional
                and None not in keywords
                and isinstance(action, ast.Constant)
                and action.value == "store"
                and (
                    kind is None
                    or (
                        isinstance(kind, ast.Name)
                        and kind.id == "str"
                        and "str" not in self.names[hook.module]
                        and not any(
                            (
                                isinstance(n, ast.Name)
                                and n.id == "str"
                                and isinstance(n.ctx, ast.Store)
                            )
                            or (isinstance(n, ast.arg) and n.arg == "str")
                            for n in nodes
                        )
                    )
                )
                and not {"nargs", "const"}.intersection(keywords)
            )
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    declarations[arg.value].append(supported)
        return {key for key, values in declarations.items() if values == [True]}

    def test(self, module, node, cls=None):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not (
            node.name.startswith("test_")
            and self.fixture_info(Function(module, node)) is None
        ):
            return
        self.result.test_count += 1
        outer = self.result
        pending = [{}]
        while pending:
            self.fixture_params = pending.pop()
            self.result = outer.empty_case()
            try:
                self.test_case(module, node, cls)
                self.dependency_case(module, node, cls)
            except FixtureChoice as choice:
                name, values = choice.args
                pending.extend(
                    {**self.fixture_params, name: val} for val in reversed(values)
                )
            finally:
                outer.merge_case(self.result)
                self.result = outer

    def dependency_case(self, module, node, cls):
        prefixes = self.dependency_plan(module, node, cls)
        if not prefixes:
            return
        outer = self.result
        common = None
        unresolved_sites = set()
        try:
            # A sibling may have run before the consumer. Retain only evidence
            # present for every supported prefix, not merely source order.
            for prefix in prefixes:
                self.result = outer.empty_case()
                shared = SharedState()
                for predecessor in prefix:
                    if not self.test_case(
                        module, predecessor, cls, shared, replay=True
                    ):
                        return
                self.test_case(module, node, cls, shared)
                sections = (
                    {"steve": self.result.steve_evidence()}
                    if self.projection
                    else {
                        "matched": self.result.matched,
                        "outside": self.result.outside,
                    }
                )
                hits = {
                    (field, key, item)
                    for field, entries in sections.items()
                    for key, items in entries.items()
                    for item in items
                }
                unresolved_sites.update(
                    (method, item.phase, item.chain)
                    for (method, _), items in self.result.unresolved.items()
                    for item in items
                )
                common = hits if common is None else common & hits
                if not common:
                    return
        except FixtureChoice:
            # The predecessor introduced a scenario the consumer did not enumerate.
            return
        finally:
            self.result = outer
            self.replaying = False
        for field, key, item in common or ():
            if field == "steve":
                outer.steve.setdefault(key[:2], {}).setdefault(key[2], set()).add(item)
            else:
                getattr(outer, field)[key].add(item)
                self.clear_recovered_path(outer, key[0], item, unresolved_sites)

    @staticmethod
    def clear_recovered_path(result, method, item, unresolved_sites):
        if (method, item.phase, item.chain) in unresolved_sites:
            return
        key = (method, "dynamic request path")
        items = result.unresolved.get(key)
        if not items:
            return
        remaining = {
            old for old in items if (old.phase, old.chain) != (item.phase, item.chain)
        }
        if remaining:
            result.unresolved[key] = remaining
        else:
            del result.unresolved[key]

    def dependency_plan(self, module, node, cls):
        if (
            cls is None
            or cls.bases
            or cls.keywords
            or not isinstance(node, ast.FunctionDef)
        ):
            return None
        consumer = self.dependency_marker(module, node)
        if consumer is None or not consumer.depends:
            return None
        members = [part for part in cls.body if isinstance(part, ast.FunctionDef)]
        if any(part.name.startswith(("setup", "teardown", "__")) for part in members):
            return None
        # Dynamic/module marks and method-specific parametrization can alter
        # grouping or run a predecessor with another fixture instance.
        if "pytestmark" in self.names[module] or any(
            isinstance(part, ast.AsyncFunctionDef) for part in cls.body
        ):
            return None
        parameterized = self.shared_parametrization(module, cls)
        if parameterized is None:
            return None
        specs, sources, trial_names = {}, {}, set()
        for part in members:
            if not part.name.startswith("test_"):
                continue
            if part.name in trial_names:
                return None
            trial_names.add(part.name)
            pending = list(part.body)
            while pending:
                stmt = pending.pop()
                if isinstance(stmt, ast.Return):
                    # A successful early exit may have skipped the shared writes.
                    return None
                if not isinstance(
                    stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    pending.extend(ast.iter_child_nodes(stmt))
            spec = self.dependency_marker(module, part, allow_unmarked=True)
            if spec is None:
                return None
            args = part.args.posonlyargs + part.args.args + part.args.kwonlyargs
            if parameterized and (
                not parameterized <= {arg.arg for arg in args}
                or (spec.depends and not spec.same_param)
            ):
                return None
            specs[part] = spec
            if spec.name is None:
                continue  # Unmarked siblings can still write to a shared fixture.
            if spec.scope != consumer.scope or (parameterized and spec.name):
                return None
            default_name = (
                f"{cls.name}::{part.name}" if spec.scope == "module" else part.name
            )
            name = spec.name or default_name
            if name in sources:
                return None
            sources[name] = part
        if consumer.scope == "module" and self.external_dependency_alias(
            module, cls, sources
        ):
            return None
        if any(set(spec.depends) - sources.keys() for spec in specs.values()):
            return None
        graph = {
            part: {sources[name] for name in spec.depends}
            for part, spec in specs.items()
        }
        return dependency_prefixes(graph, node)

    def external_dependency_alias(self, module, cls, names):
        for other in self.modules[module].body:
            if other is cls:
                continue
            if isinstance(other, ast.ClassDef) and other.name == cls.name:
                return True
            for part in other.body if isinstance(other, ast.ClassDef) else [other]:
                if not isinstance(part, ast.FunctionDef):
                    continue
                for mark in part.decorator_list:
                    if (
                        isinstance(mark, ast.Call)
                        and self.reference(mark.func, module)
                        == Symbol("pytest.mark.dependency")
                        and any(
                            kw.arg is None
                            or kw.arg == "name"
                            and (
                                not isinstance(kw.value, ast.Constant)
                                or kw.value.value in names
                            )
                            for kw in mark.keywords
                        )
                    ):
                        return True
        return False

    def dependency_marker(self, module, node, *, allow_unmarked=False):
        markers = []
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            ref = self.reference(target, module)
            if not isinstance(ref, Symbol) or not ref.name.startswith("pytest.mark."):
                return None
            if ref.name in {"pytest.mark.parametrize", "pytest.mark.xfail"}:
                return None
            if ref.name == "pytest.mark.dependency" and isinstance(decorator, ast.Call):
                markers.append(decorator)
        if not markers and allow_unmarked:
            return Dependency()
        if len(markers) != 1:
            return None
        marker = markers[0]
        flags = {kw.arg: kw.value for kw in marker.keywords}
        if marker.args or not flags.keys() <= {"scope", "param", "name", "depends"}:
            return None
        depends = (
            self.literal_params(flags.pop("depends")) if "depends" in flags else ()
        )
        if (
            depends is None
            or len(depends) > DEPENDENCY_LIMIT
            or not all(isinstance(flag, ast.Constant) for flag in flags.values())
        ):
            return None
        args = {key: flag.value for key, flag in flags.items()}
        scope, name = args.get("scope", "module"), args.get("name")
        if scope not in ("module", "class") or (
            name is not None and not isinstance(name, str)
        ):
            return None
        return Dependency(depends, scope, args.get("param") is True, name or "")

    def shared_parametrization(self, module, cls):
        """Allow only bounded class-wide indirect parameters with implicit IDs."""
        fixtures = self.fixture_registry(module, cls)
        seen = set()
        for mark in cls.decorator_list:
            ref = self.reference(
                mark.func if isinstance(mark, ast.Call) else mark, module
            )
            if not isinstance(ref, Symbol) or not ref.name.startswith("pytest.mark."):
                return None
            if ref.name in {"pytest.mark.xfail", "pytest.mark.dependency"}:
                return None
            if ref.name != "pytest.mark.parametrize":
                continue
            if (
                not isinstance(mark, ast.Call)
                or len(mark.args) != 2
                or len(mark.keywords) != 1
            ):
                return None
            name, values = mark.args
            flag = mark.keywords[0]
            if (
                flag.arg != "indirect"
                or self.literal(flag.value) is not True
                or not isinstance(name, ast.Constant)
                or not isinstance(name.value, str)
                or name.value in seen
                or name.value not in fixtures
                or fixtures[name.value][1].get("scope") != Text("class")
                or not isinstance(values, (ast.List, ast.Tuple))
                or not 1 <= len(values.elts) <= 4
            ):
                return None
            choices = [self.indirect_value(module, value) for value in values.elts]
            if None in choices or len(set(choices)) != len(choices):
                return None
            seen.add(name.value)
        return seen if len(seen) <= 1 else None

    @staticmethod
    def literal(node):
        return node.value if isinstance(node, ast.Constant) else None

    def indirect_value(self, module, node):
        if isinstance(node, ast.Call) and self.reference(node.func, module) == Symbol(
            "pytest.param"
        ):
            if len(node.args) != 1 or any(
                kw.arg != "marks"
                or not isinstance(self.reference(kw.value, module), Symbol)
                or not self.reference(kw.value, module).name.startswith("pytest.mark.")
                or self.reference(kw.value, module).name.endswith(
                    (".xfail", ".parametrize")
                )
                for kw in node.keywords
            ):
                return None
            node = node.args[0]
        value = self.literal(node)
        return value if isinstance(value, str) else None

    def test_case(self, module, node, cls, shared=None, *, replay=False):
        self.test_name = "::".join(
            [self.files[module]] + ([cls.name] if cls else []) + [node.name]
        )
        self.chain = [self.site(module, node)]
        self.phase = "call"
        self.replaying = replay
        self.shared_scenario = shared is not None
        self.replay_aborted = False
        self.active = set()
        self.uncertain = 0
        self.response_entry = False
        self.fixtures = self.fixture_registry(module, cls)
        self.fixture_values = dict(shared.values) if shared is not None else {}
        self.used_fixtures = set()
        self.budget = 5000
        self.deferred = []
        self.fixture_context = (None, None)
        receiver = Instance(f"{module}.{cls.name}") if cls else None
        markers = node.decorator_list + (cls.decorator_list if cls else [])
        for raw in self.modules[module].body:
            if isinstance(raw, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "pytestmark" for t in raw.targets
            ):
                markers += (
                    raw.value.elts
                    if isinstance(raw.value, (ast.List, ast.Tuple))
                    else [raw.value]
                )
        # Parametrize can replace a fixture entirely or supply its own request.param.
        # Do not evaluate the fixture with its declaration defaults in either case.
        for marker in markers:
            if isinstance(marker, ast.Call) and self.reference(
                marker.func, module
            ) == Symbol("pytest.mark.parametrize"):
                self.skip_parametrized_fixtures(marker, module)
        for marker in markers:
            if isinstance(marker, ast.Call) and self.reference(
                marker.func, module
            ) == Symbol("pytest.mark.usefixtures"):
                for arg in marker.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        self.fixture(arg.value)
                    else:
                        self.diagnostic("dynamic usefixtures", module, marker)
        for name, (_, info) in self.fixtures.items():
            if info.get("autouse") is True:
                self.fixture(name)
        args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        positional = args[1:] if receiver else args
        self.invoke(
            Function(module, node, receiver),
            [],
            {arg.arg: self.fixture(arg.arg) for arg in positional},
        )
        self.finish_case(shared, replay)
        if replay:
            shared.values.update(
                {
                    name: value
                    for name, value in self.fixture_values.items()
                    if self.fixtures[name][1].get("scope") == Text("class")
                }
            )
            return not self.replay_aborted

    def finish_case(self, shared, replay):
        deferred = self.deferred
        if shared is not None and not replay:
            root = self.chain[0]
            deferred = [
                (fn, body, env, (root, *chain[1:]), ctx)
                for fn, body, env, chain, ctx in shared.deferred
                if ctx[1] in self.used_fixtures
            ] + deferred
        if replay:
            shared.deferred.extend(
                entry for entry in deferred if entry[-1][0] == "class"
            )
        for function, body, env, chain, (scope, _) in reversed(deferred):
            if replay and scope in ("class", "module", "package", "session"):
                continue
            self.phase, self.chain = "teardown", list(chain)
            self.block(body, function.module, env)

    def skip_parametrized_fixtures(self, marker, module):
        raw_names = (
            marker.args[0]
            if marker.args
            else next(
                (kw.value for kw in marker.keywords if kw.arg == "argnames"), None
            )
        )
        if isinstance(raw_names, ast.Constant) and isinstance(raw_names.value, str):
            names = tuple(name.strip() for name in raw_names.value.split(","))
        else:
            names = self.literal_params(raw_names)
        overridden = (
            self.fixtures.keys() if names is None else self.fixtures.keys() & set(names)
        )
        if overridden:
            self.fixture_values.update(dict.fromkeys(overridden, UNKNOWN))
            self.diagnostic("fixture overrides via parametrize", module, marker)

    def fixture(self, name):
        if name == "request":
            return Builtin("fixture request", UNKNOWN)
        self.used_fixtures.add(name)
        if name in self.fixture_values:
            return self.fixture_values[name]
        if name not in self.fixtures:
            return UNKNOWN
        function, info = self.fixtures[name]
        self.fixture_values[name] = UNKNOWN
        previous = self.phase
        self.phase = "setup"
        self.chain.append(self.site(function.module, function.node))
        try:
            if "params" in info and name not in self.fixture_params:
                values = info["params"]
                if values and len(values) <= 4 and len(self.fixture_params) < 2:
                    raise FixtureChoice(name, values)
                self.diagnostic(
                    "unsupported fixture parameters", function.module, function.node
                )
                return UNKNOWN
            args = (
                function.node.args.posonlyargs
                + function.node.args.args
                + function.node.args.kwonlyargs
            )
            if function.receiver is not None:
                args = args[1:]
            bindings = {
                arg.arg: Builtin("fixture request", Text(self.fixture_params[name]))
                if arg.arg == "request" and name in self.fixture_params
                else self.fixture(arg.arg)
                for arg in args
            }
            scope = info.get("scope")
            previous_context = self.fixture_context
            self.fixture_context = (
                scope.value if isinstance(scope, Text) else None,
                name,
            )
            try:
                value = self.invoke(function, [], bindings, fixture=True)
            finally:
                self.fixture_context = previous_context
            if self.shared_scenario and scope in (
                Text("module"),
                Text("package"),
                Text("session"),
            ):
                # Other classes/modules may have changed a wider-scoped container.
                self.invalidate(value)
            self.fixture_values[name] = value
            return value
        finally:
            self.chain.pop()
            self.phase = previous

    def evidence(self, module, node, templates=()):
        return Evidence(
            self.test_name,
            self.phase,
            tuple(self.chain + [self.site(module, node)]),
            templates,
        )

    def diagnostic(self, reason, module, node):
        if not self.replaying:
            self.result.scan_diagnostics[(reason,)].add(self.evidence(module, node))

    def invoke(self, function, args, kwargs, fixture=False, *, guards=frozenset()):
        node = function.node
        if isinstance(node, ast.AsyncFunctionDef):
            self.invalidate_arguments(args, kwargs)
            self.diagnostic("async function", function.module, node)
            return UNKNOWN
        if isinstance(node, ast.Lambda):
            return (
                self.eval(node.body, function.module, dict(function.closure or {}))
                if not args and not kwargs and not node.args.args
                else UNKNOWN
            )
        token = (function.module, node.lineno)
        self.budget -= 1
        if token in self.active or len(self.active) >= 24 or self.budget < 0:
            self.invalidate_arguments(args, kwargs)
            self.invalidate(function)
            self.diagnostic("recursion or analysis budget", function.module, node)
            return UNKNOWN
        sig = node.args
        parameters = sig.posonlyargs + sig.args
        env = dict(function.closure or {})
        env[RESPONSE_GUARDS] = guards
        env.pop(PARTIAL_RETURN, None)
        actual = ([function.receiver] if function.receiver is not None else []) + args
        if len(actual) > len(parameters) and sig.vararg is None:
            self.invalidate_arguments(args, kwargs)
            self.diagnostic("unsupported call binding", function.module, node)
            return UNKNOWN
        for i, parameter in enumerate(parameters):
            default_index = i - len(parameters) + len(sig.defaults)
            default = (
                self.eval(sig.defaults[default_index], function.module, {})
                if default_index >= 0 and None not in kwargs
                else UNKNOWN
            )
            env[parameter.arg] = (
                actual[i] if i < len(actual) else kwargs.get(parameter.arg, default)
            )
        if sig.vararg:
            start = len(parameters)
            env[sig.vararg.arg] = tuple(actual[start:])
        for parameter, default in zip(sig.kwonlyargs, sig.kw_defaults):
            env[parameter.arg] = kwargs.get(
                parameter.arg,
                self.eval(default, function.module, {})
                if None not in kwargs
                else UNKNOWN,
            )
        owner = self.method_owners.get(node)
        if sig.kwarg and (self.projection or owner in (API, MANAGER)):
            bound = {parameter.arg for parameter in sig.args + sig.kwonlyargs}
            extras = {key: value for key, value in kwargs.items() if key not in bound}
            env[sig.kwarg.arg] = extras if self.projection else Container(extras)
        if self.projection and isinstance(function.receiver, Instance):
            bases = list(self.bases(owner)) if owner else []
            if len(bases) == 1:
                env.setdefault("super", Builtin("super", (bases[0], function.receiver)))
        self.active.add(token)
        try:
            if node is self.delegate:
                self.block(node.body[:2], function.module, env)
                raw, response = env["raw"], env.get("resp", UNKNOWN)
                if isinstance(response, Response) and raw is False:
                    return ResponseField(response, "status"), ResponseField(
                        response, "body"
                    )
                return response if raw is True else UNKNOWN
            for i, stmt in enumerate(node.body):
                if (
                    fixture
                    and isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Yield)
                ):
                    value = self.eval(stmt.value.value, function.module, env)
                    following = i + 1
                    self.deferred.append(
                        (
                            function,
                            node.body[following:],
                            env,
                            tuple(self.chain),
                            self.fixture_context,
                        )
                    )
                    return value
                if (
                    fixture
                    and isinstance(stmt, ast.Try)
                    and not stmt.handlers
                    and stmt.finalbody
                ):
                    yields = [
                        j
                        for j, part in enumerate(stmt.body)
                        if isinstance(part, ast.Expr)
                        and isinstance(part.value, ast.Yield)
                    ]
                    if len(yields) == 1:
                        boundary = yields[0]
                        stopped, value = self.block(
                            stmt.body[:boundary], function.module, env
                        )
                        if stopped:
                            self.block(stmt.finalbody, function.module, env)
                            return value
                        value = self.eval(
                            stmt.body[boundary].value.value, function.module, env
                        )
                        following = boundary + 1
                        self.deferred.append(
                            (
                                function,
                                stmt.body[following:] + stmt.finalbody,
                                env,
                                tuple(self.chain),
                                self.fixture_context,
                            )
                        )
                        return value
                stopped, value = self.statement(stmt, function.module, env)
                if stopped:
                    if env.get(PARTIAL_RETURN) and self.contains_response(value):
                        return UNKNOWN
                    return value
            return UNKNOWN
        finally:
            self.active.remove(token)

    def assign(self, target, value, env, module):
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = self.unpack(target.elts, value)
            for item, element in zip(target.elts, items):
                self.assign(item, element, env, module)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, value, env, module)
        elif isinstance(target, ast.Subscript):
            owner = self.eval(target.value, module, env)
            key = self.subscript_key(target.slice, module, env)
            if isinstance(owner, Container):
                self.store(owner, key, value)
            elif isinstance(owner, ResponseField):
                self.invalidate(owner)
            elif self.projection and isinstance(owner, dict):
                owner[None] = UNKNOWN
            else:
                self.invalidate(value)
        elif self.projection and isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name):
                owner = env.get(target.value.id)
                if isinstance(owner, dict):
                    owner[None] = UNKNOWN
                elif isinstance(owner, Builtin) and owner.name == "model instance":
                    owner.receiver[1].clear()
        if isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name) and response_value(
                env.get(target.value.id)
            ):
                self.invalidate(env[target.value.id])
            self.invalidate(value)

    @staticmethod
    def unpack(targets, value):
        items = sequence(value)
        if items is not None and len(items) <= VALUE_LIMIT:
            star = next(
                (i for i, t in enumerate(targets) if isinstance(t, ast.Starred)), None
            )
            if star is None and len(items) == len(targets):
                return items
            if star is not None and len(items) >= len(targets) - 1:
                end = len(items) - (len(targets) - star - 1)
                return (*items[:star], Container(list(items[star:end])), *items[end:])
        return (UNKNOWN,) * len(targets)

    @staticmethod
    def invalidate(value, seen=None):
        if seen is None:
            seen = set()
        if id(value) in seen:
            return
        seen.add(id(value))
        if isinstance(value, Container):
            value.valid = False
            items = (
                value.values.values()
                if isinstance(value.values, dict)
                else value.values
            )
            for item in items:
                Scanner.invalidate(item, seen)
        elif isinstance(value, tuple):
            for item in value:
                Scanner.invalidate(item, seen)
        elif isinstance(value, Function) and value.closure:
            for item in value.closure.values():
                Scanner.invalidate(item, seen)
        elif isinstance(value, Builtin) and value.name == "container method":
            Scanner.invalidate(value.receiver[0], seen)
        elif isinstance(value, ResponseField) and value.field != "status":
            Scanner.invalidate(value.response, seen)
        elif isinstance(value, Response):
            value.valid = False
        elif isinstance(value, Builtin) and value.name in {
            "response json",
            "response method",
        }:
            Scanner.invalidate(value.receiver, seen)

    @staticmethod
    def invalidate_arguments(args, kwargs):
        for value in [*args, *kwargs.values()]:
            Scanner.invalidate(value)

    def store(self, owner, key, value):
        if (
            self.uncertain
            or not owner.valid
            or key is UNKNOWN
            or isinstance(key, slice)
        ):
            self.invalidate(owner)
            return
        try:
            owner.values[key] = value
        except (IndexError, TypeError):
            self.invalidate(owner)
        if len(owner.values) > VALUE_LIMIT:
            self.invalidate(owner)

    @contextmanager
    def uncertain_flow(self):
        self.uncertain += 1
        try:
            yield
        finally:
            self.uncertain -= 1

    def block(self, body, module, env):
        for stmt in body:
            stopped, value = self.statement(stmt, module, env)
            if stopped:
                return stopped, value
        return False, UNKNOWN

    @staticmethod
    def add_guard(env, check, branch):
        if isinstance(check, StatusCheck):
            fact = StatusCheck(check.response, check.equal == branch)
            env[RESPONSE_GUARDS] = env.get(RESPONSE_GUARDS, frozenset()) | {fact}

    @staticmethod
    def contains_response(value, seen=None):
        if seen is None:
            seen = set()
        if id(value) in seen:
            return False
        seen.add(id(value))
        if response_value(value):
            return True
        if isinstance(value, Container):
            value = value.values
        if isinstance(value, dict):
            value = list(value.values())
        return isinstance(value, (list, tuple)) and any(
            Scanner.contains_response(item, seen) for item in value
        )

    def statement(self, stmt, module, env):
        if isinstance(stmt, ast.Return):
            return True, self.eval(stmt.value, module, env)
        if isinstance(stmt, (ast.Raise, ast.Break, ast.Continue)):
            if self.replaying and isinstance(stmt, ast.Raise) and not self.uncertain:
                self.replay_aborted = True
            return True, UNKNOWN
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            env[stmt.name] = Function(module, stmt, closure=env)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            value = self.eval(stmt.value, module, env)
            for target in (
                stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            ):
                self.assign(target, value, env, module)
        elif isinstance(stmt, ast.If):
            check = self.eval(stmt.test, module, env)
            test = known_truth(check)
            if test is not UNKNOWN:
                return self.block(
                    stmt.body if test else stmt.orelse,
                    module,
                    env,
                )
            left, right = env.copy(), env.copy()
            self.add_guard(left, check, True)
            self.add_guard(right, check, False)
            with self.uncertain_flow():
                a, av = self.block(stmt.body, module, left)
                b, bv = self.block(stmt.orelse, module, right)
            if a and not b:
                env.update(right)
            elif b and not a:
                env.update(left)
            else:
                for key in left.keys() | right.keys():
                    if key is RESPONSE_GUARDS:
                        env[key] = left.get(key, frozenset()) & right.get(
                            key, frozenset()
                        )
                        continue
                    if key is PARTIAL_RETURN:
                        env[key] = bool(left.get(key) or right.get(key))
                        continue
                    lv, rv = left.get(key, UNKNOWN), right.get(key, UNKNOWN)
                    env[key] = (
                        lv
                        if lv is rv
                        or (isinstance(lv, (Text, Instance, Symbol)) and lv == rv)
                        else UNKNOWN
                    )
            if a != b and any(isinstance(n, ast.Return) for n in ast.walk(stmt)):
                env[PARTIAL_RETURN] = True
            return a and b, av if av is bv or isinstance(
                av, Instance
            ) and av == bv else UNKNOWN
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            incoming = env.copy()
            for item in stmt.items:
                value = self.eval(item.context_expr, module, env)
                self.assign(item.optional_vars, value, env, module)
            stopped, value = self.block(stmt.body, module, env)
            # Unknown context managers may suppress exceptions before a guard or assignment.
            env[RESPONSE_GUARDS] = incoming.get(RESPONSE_GUARDS, frozenset())
            for key, bound in list(env.items()):
                if bound is not incoming.get(key) and self.contains_response(bound):
                    env[key] = UNKNOWN
            return stopped, UNKNOWN if self.contains_response(value) else value
        elif isinstance(stmt, (ast.For, ast.While, ast.Try)):
            if isinstance(stmt, ast.For) and self.bounded_loop(stmt, module, env):
                return self.block(stmt.orelse, module, env)
            with self.uncertain_flow():
                self.flow(stmt, module, env)
        elif isinstance(stmt, ast.Expr):
            self.eval(stmt.value, module, env)
        elif isinstance(stmt, ast.Assert):
            check = self.eval(stmt.test, module, env)
            if check is False:
                if self.replaying and not self.uncertain:
                    self.replay_aborted = True
                return True, UNKNOWN
            self.add_guard(env, check, True)
            if (
                isinstance(stmt.test, ast.Name)
                and isinstance(check, Text)
                and check.value == OPTION_TEXT
            ):
                env[stmt.test.id] = replace(check, value=OPTION_NONEMPTY)
        elif not isinstance(stmt, (ast.Pass, ast.Import, ast.ImportFrom)):
            self.diagnostic("unsupported statement", module, stmt)
            for child in ast.walk(stmt):
                if isinstance(child, ast.Name) and isinstance(
                    child.ctx, (ast.Store, ast.Del)
                ):
                    self.invalidate(env.get(child.id, UNKNOWN))
                    env[child.id] = UNKNOWN
                elif isinstance(child, (ast.Subscript, ast.Attribute)) and isinstance(
                    child.ctx, (ast.Store, ast.Del)
                ):
                    self.invalidate(self.eval(child.value, module, env))
                elif isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                    self.invalidate(env.get(child.id, UNKNOWN))
        return False, UNKNOWN

    def bounded_loop(self, stmt, module, env):
        # A skipped body/early exit is not modeled as a definite mutation.
        if not isinstance(stmt.iter, ast.Call) or not isinstance(
            stmt.iter.func, ast.Name
        ):
            return False
        if (
            stmt.iter.func.id != "range"
            or "range" in env
            or "range" in self.names[module]
        ):
            return False
        if (
            stmt.iter.keywords
            or not 1 <= len(stmt.iter.args) <= 3
            or any(
                isinstance(
                    node, (ast.Break, ast.Continue, ast.Return, ast.Raise, ast.Yield)
                )
                for part in stmt.body
                for node in ast.walk(part)
            )
        ):
            return False
        args = [self.eval(arg, module, env) for arg in stmt.iter.args]
        if not all(type(arg) is int and abs(arg) <= VALUE_LIMIT for arg in args):
            return False
        if len(args) == 3 and not args[2]:
            return False
        values = range(*args)
        if len(values) > VALUE_LIMIT or self.budget < len(values):
            return False
        self.budget -= len(values)
        for value in values:
            self.assign(stmt.target, value, env, module)
            stopped, _ = self.block(stmt.body, module, env)
            if stopped:
                # Only analyze the loop as a producer on a successful path.
                for item in env.values():
                    self.invalidate(item)
                break
        return True

    def flow(self, stmt, module, env):
        if isinstance(stmt, ast.For):
            iterable = self.eval(stmt.iter, module, env)
            if sequence(iterable) == ():
                self.block(stmt.orelse, module, env)
                return
            local = env.copy()
            self.assign(stmt.target, UNKNOWN, local, module)
        elif isinstance(stmt, ast.While):
            if self.eval(stmt.test, module, env) is False:
                self.block(stmt.orelse, module, env)
                return
            local = env.copy()
        else:
            local = env.copy()
        # A previous iteration/exception can change local bindings. Do not guess them.
        assigned = {
            node.id
            for node in ast.walk(stmt)
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
        }
        local.update(dict.fromkeys(assigned, UNKNOWN))
        if isinstance(stmt, ast.Try) and any(
            isinstance(n, ast.Yield) for n in ast.walk(stmt)
        ):
            self.diagnostic("nested fixture yield", module, stmt)
            env.update(dict.fromkeys(assigned, UNKNOWN))
            return
        self.block(stmt.body, module, local)
        if (
            isinstance(stmt, ast.While)
            and not self.response_entry
            and self.budget > 0
            and any(response_value(env.get(key, UNKNOWN)) for key in assigned)
        ):
            # Separately collect evidence from the first entry, before any back edge.
            # Do not let first-iteration bindings escape the loop.
            self.budget -= 1
            self.response_entry = True
            try:
                self.block(stmt.body, module, env.copy())
            finally:
                self.response_entry = False
        for handler in getattr(stmt, "handlers", []):
            handler_env = local.copy()
            handler_env[RESPONSE_GUARDS] = env.get(RESPONSE_GUARDS, frozenset())
            for key in assigned:
                if self.contains_response(handler_env.get(key)):
                    handler_env[key] = UNKNOWN
            self.block(handler.body, module, handler_env)
        self.block(stmt.orelse, module, local.copy())
        self.block(getattr(stmt, "finalbody", []), module, local.copy())
        env.update(dict.fromkeys(assigned, UNKNOWN))
        if any(isinstance(n, ast.Return) for n in ast.walk(stmt)):
            env[PARTIAL_RETURN] = True

    def attribute(self, value, attr):
        if isinstance(value, Container):
            return Builtin("container method", (value, attr))
        if isinstance(value, Response):
            if attr == "status_code":
                return ResponseField(value, "status")
            if attr == "json":
                return Builtin("response json", value)
            return Builtin("response method", value)
        if isinstance(value, ResponseField) and value.field != "status":
            return Builtin("response method", value)
        if self.projection:
            if isinstance(value, Choices):
                return Choices(
                    tuple(self.attribute(item, attr) for item in value.values)
                )
            if isinstance(value, Builtin) and value.name == "super instance":
                parent, instance = value.receiver
                member = self.member(Instance(parent), attr)
                if isinstance(member, Function):
                    member.receiver = instance
                return member
            if isinstance(value, dict) and attr in {
                "update",
                "pop",
                "clear",
                "setdefault",
            }:
                return Builtin("keyword mutation", (attr, value))
            if isinstance(value, Builtin) and value.name == "model instance":
                _, fields = value.receiver
                if attr in fields:
                    return fields[attr]
                return UNKNOWN
            if self.model_class(value):
                method = self.member(Instance(value.name), attr)
                if isinstance(method, Function) and self.simple_factory(method.node):
                    method.receiver = value
                    return method
                return UNKNOWN
        if isinstance(value, Instance) and value.name in self.classes:
            if value.name == API:
                if attr == "session":
                    return SESSION
                if attr == "endpoint":
                    return BASE_URL
                if attr in self.managers:
                    return self.managers[attr]
                if attr == "cluster_version":
                    return Builtin("property", self.member(value, attr))
            if attr == "api" and self.subclass(value.name, MANAGER):
                return Instance(API)
            if value.versioned and len(self.variants.get(value.name, ())) > 1:
                if not self.invariant_member(value.name, attr):
                    if self.projection:
                        choices = self.variant_members(value.name, attr)
                        if choices is not UNKNOWN:
                            return choices
                    return Builtin("version dispatch")
            return self.member(value, attr)
        if isinstance(value, Symbol):
            return self.symbol(Symbol(f"{value.name}.{attr}"))
        if isinstance(value, Text):
            if attr == "lower" and _option_text(value.value):
                return Builtin("option lower", value)
            if attr == "format":
                return Builtin("format", value)
        if value is SESSION and attr in VERBS:
            return Builtin("http", attr.upper())
        if isinstance(value, Builtin) and value.name == "executor" and attr == "submit":
            return Builtin("submit")
        if isinstance(value, Builtin) and value.name == "namespace":
            return value.receiver.get(attr, UNKNOWN)
        if (
            isinstance(value, Builtin)
            and value.name == "parsed datetime"
            and attr == "strftime"
        ):
            return Builtin("parsed strftime", value.receiver)
        if isinstance(value, Builtin) and value.name == "fixture request":
            if attr == "config":
                return Builtin("pytest config")
            return (
                value.receiver if attr == "param" else Symbol(f"pytest.request.{attr}")
            )
        if (
            isinstance(value, Builtin)
            and value.name == "pytest config"
            and attr == "getoption"
        ):
            return Builtin("pytest getoption")
        return UNKNOWN

    def variant_members(self, name, attr):
        """Retain bounded alternatives only for source-defined manager variants."""
        variants = self.variants[name]
        if len(variants) > 4 or not all(self.simple_manager(v) for v in variants):
            return UNKNOWN
        values = tuple(self.member(Instance(v), attr) for v in variants)
        if all(self.model_class(value) for value in values) or all(
            isinstance(value, Function) and not value.node.decorator_list
            for value in values
        ):
            return Choices(values)
        return UNKNOWN

    def simple_manager(self, candidate, seen=()):
        if candidate == MANAGER:
            return True
        if candidate in seen:
            return False
        _, cls = self.classes[candidate]
        bases = list(self.bases(candidate))
        dynamic = {
            "__getattribute__",
            "__getattr__",
            "__setattr__",
            "__new__",
            "__init_subclass__",
            "__init__",
            "for_version",
            "is_support",
        }
        return (
            len(cls.bases) == len(bases) == 1
            and not cls.decorator_list
            and not cls.keywords
            and not any(
                getattr(stmt, "name", None) in dynamic
                or (
                    isinstance(stmt, ast.Assign)
                    and any(
                        isinstance(t, ast.Name) and t.id in dynamic
                        for t in stmt.targets
                    )
                )
                for stmt in cls.body
            )
            and self.simple_manager(bases[0], seen + (candidate,))
        )

    def model_class(self, value):
        return (
            isinstance(value, Symbol)
            and value.name.startswith("harvester_api.models.")
            and value.name in self.classes
        )

    @staticmethod
    def simple_factory(node):
        return (
            len(node.decorator_list) == len(node.body) == 1
            and isinstance(node.decorator_list[0], ast.Name)
            and node.decorator_list[0].id == "classmethod"
            and bool(node.args.args)
            and isinstance(node.body[0], ast.Return)
            and isinstance(node.body[0].value, ast.Call)
            and isinstance(node.body[0].value.func, ast.Name)
            and node.body[0].value.func.id == node.args.args[0].arg
        )

    def construct_model(self, symbol, args, kwargs):
        """Interpret only plain model constructors that copy arguments into fields."""
        name = symbol.name
        seen = set()
        hierarchy = []
        while name not in seen:
            seen.add(name)
            module, cls = self.classes[name]
            hierarchy.append(cls)
            if (
                cls.decorator_list
                or cls.keywords
                or any(
                    getattr(stmt, "name", "").startswith("__")
                    and stmt.name not in ("__init__", "__repr__")
                    for stmt in cls.body
                )
            ):
                return UNKNOWN
            ctor = next(
                (
                    stmt
                    for stmt in cls.body
                    if isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__"
                ),
                None,
            )
            if ctor is not None:
                break
            bases = list(self.bases(name))
            if (
                len(cls.bases) != 1
                or len(bases) != 1
                or not self.model_class(Symbol(bases[0]))
            ):
                return UNKNOWN
            name = bases[0]
        else:
            return UNKNOWN
        sig = ctor.args
        params = [arg.arg for arg in sig.args]
        if (
            ctor.decorator_list
            or sig.kwonlyargs
            or sig.posonlyargs
            or sig.vararg
            or sig.kwarg
            or not params
            or len(args) >= len(params)
        ):
            return UNKNOWN
        provided = dict(zip(params[1:], args))
        if provided.keys() & kwargs.keys() or not kwargs.keys() <= set(params[1:]):
            return UNKNOWN
        first_default = len(params) - len(sig.defaults)
        defaults = dict(zip(params[first_default:], sig.defaults))
        if not all(isinstance(value, ast.Constant) for value in defaults.values()):
            return UNKNOWN
        values = {
            **{key: self.constant(val) for key, val in defaults.items()},
            **provided,
            **kwargs,
        }
        if values.keys() != set(params[1:]):
            return UNKNOWN
        fields = {}
        for stmt in ctor.body:
            if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
                return UNKNOWN
            target = stmt.targets[0]
            if (
                not isinstance(target, ast.Attribute)
                or not isinstance(target.value, ast.Name)
                or target.value.id != params[0]
                or not isinstance(stmt.value, ast.Name)
                or stmt.value.id not in values
            ):
                return UNKNOWN
            fields[target.attr] = values[stmt.value.id]
        if any(not self.passive_model(cls, fields) for cls in hierarchy):
            return UNKNOWN
        return Builtin("model instance", (symbol.name, fields))

    @staticmethod
    def passive_model(cls, fields):
        """Reject descriptors or model methods that can mutate/escape the instance."""
        for stmt in cls.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                continue
            if not isinstance(stmt, ast.FunctionDef) or stmt.name in fields:
                return False
            if stmt.name == "__init__" or Scanner.simple_factory(stmt):
                continue
            if stmt.decorator_list or not stmt.args.args:
                return False
            receiver = stmt.args.args[0].arg
            walk = list(ast.walk(stmt))
            reads = {
                node.value
                for node in walk
                if isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Load)
                and node.attr in fields
            }
            if any(
                isinstance(node, ast.Name) and node.id == receiver and node not in reads
                for node in walk
            ):
                return False
        return True

    def invariant_member(self, name, attr):
        """Prove common code and self dependencies for simple indexed variants."""
        key = (name, attr)
        if key in self.version_members:
            return self.version_members[key]
        variants = [Instance(candidate) for candidate in self.variants[name]]

        def shared(member):
            values = [self.member(candidate, member) for candidate in variants]
            first = values[0]
            if isinstance(first, Function):
                if all(
                    isinstance(value, Function) and value.node is first.node
                    for value in values
                ):
                    return first
            elif isinstance(first, Text) and all(value == first for value in values):
                return first
            return UNKNOWN

        def simple_hierarchy(candidate, seen=()):
            if candidate == MANAGER:
                return True
            if candidate in seen:
                return False
            _, cls = self.classes[candidate]
            bases = list(self.bases(candidate))
            dynamic = {
                "__getattribute__",
                "__getattr__",
                "__setattr__",
                "__new__",
                "__init_subclass__",
            }
            return (
                len(cls.bases) == len(bases) == 1
                and not cls.decorator_list
                and not cls.keywords
                and not any(getattr(stmt, "name", None) in dynamic for stmt in cls.body)
                and simple_hierarchy(bases[0], seen + (candidate,))
            )

        def check(member, seen):
            value = shared(member)
            if not isinstance(value, Function):
                return isinstance(value, Text)
            if member in seen:
                return True
            node = value.node
            parameters = node.args.posonlyargs + node.args.args
            if not parameters or node.decorator_list:
                return False
            receiver = parameters[0].arg
            walk = list(ast.walk(node))
            names = {n for n in walk if isinstance(n, ast.Name) and n.id == receiver}
            attrs = [
                n for n in walk if isinstance(n, ast.Attribute) and n.value in names
            ]
            if names != {n.value for n in attrs} or any(
                not isinstance(n.ctx, ast.Load) for n in attrs
            ):
                return False
            for dependency in {n.attr for n in attrs}:
                if dependency == "api":
                    prop = shared("api")
                    if (
                        not isinstance(prop, Function)
                        or prop.module != MANAGER.rpartition(".")[0]
                    ):
                        return False
                elif not check(dependency, seen | {member}):
                    return False
            return True

        ctor = shared("__init__")
        factory = shared("for_version")
        base_module = MANAGER.rpartition(".")[0]
        proven = (
            all(simple_hierarchy(candidate.name) for candidate in variants)
            and all(
                isinstance(fn, Function) and fn.module == base_module
                for fn in (ctor, factory)
            )
            and check(attr, set())
        )
        self.version_members[key] = proven
        return proven

    def subscript_key(self, node, module, env):
        if isinstance(node, ast.Slice):
            parts = [
                self.eval(part, module, env)
                for part in (node.lower, node.upper, node.step)
            ]
            parts = (
                val if part is not None else None
                for val, part in zip(parts, (node.lower, node.upper, node.step))
            )
            start, end, step = parts
            if (
                all(val is None or type(val) is int for val in (start, end, step))
                and step != 0
            ):
                return slice(start, end, step)
            return UNKNOWN
        return container_keys([self.eval(node, module, env)])[0]

    @staticmethod
    def lookup(owner, key):
        if (
            isinstance(owner, Text)
            and _option_text(owner.value)
            and isinstance(key, slice)
            and key.start in (0, None)
            and key.step in (1, None)
            and type(key.stop) is int
            and 0 <= key.stop <= TEXT_LIMIT
        ):
            # A bounded head slice can preserve a fixed prefix, but not a suffix
            # following the first variable-width substitution.
            prefix, marker, suffix = re.split(
                f"({OPTION_TEXT}|{OPTION_NONEMPTY})", owner.value, 1
            )
            if suffix or not (not prefix or SEGMENT.fullmatch(prefix)):
                return UNKNOWN
            if key.stop <= len(prefix):
                return Text(prefix[: key.stop], owner.templates)
            return replace(owner, value=prefix + marker)
        if key is UNKNOWN:
            Scanner.invalidate(owner)
            return UNKNOWN
        if not isinstance(owner, (Container, tuple)):
            return UNKNOWN
        if isinstance(owner, Container) and not owner.valid:
            return UNKNOWN
        raw = owner.values if isinstance(owner, Container) else owner
        try:
            value = raw[key]
        except (IndexError, KeyError, TypeError):
            return UNKNOWN
        return Container(value) if isinstance(value, list) else value

    def eval(self, node, module, env):
        if isinstance(node, ast.Constant):
            return self.constant(node)
        if isinstance(node, ast.Name):
            return env.get(node.id, self.global_name(module, node.id))
        if isinstance(node, ast.Attribute):
            result = self.attribute(self.eval(node.value, module, env), node.attr)
            if isinstance(result, Builtin) and result.name == "property":
                return self.call(result.receiver, [], {}, module, node)
            return result
        if isinstance(node, ast.Subscript):
            owner = self.eval(node.value, module, env)
            key = self.subscript_key(node.slice, module, env)
            if isinstance(owner, ResponseField) and owner.response.valid:
                if owner.field == "body" and key == "metadata":
                    return ResponseField(owner.response, "metadata")
                if (
                    owner.field == "metadata"
                    and key == "name"
                    and StatusCheck(owner.response, True)
                    in env.get(RESPONSE_GUARDS, ())
                ):
                    return Text(
                        RESPONSE_NAME, (owner.response.site, self.site(module, node))
                    )
            return self.lookup(owner, key)
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self.eval(node.left, module, env)
            right = self.eval(node.comparators[0], module, env)
            if type(left) is int:
                left, right = right, left
            op = node.ops[0]
            if (
                isinstance(op, (ast.Eq, ast.NotEq))
                and isinstance(left, ResponseField)
                and left.field == "status"
                and type(right) is int
                and right == left.response.status
            ):
                check = StatusCheck(left.response, isinstance(op, ast.Eq))
                guards = env.get(RESPONSE_GUARDS, ())
                if check in guards:
                    return True
                if StatusCheck(check.response, not check.equal) in guards:
                    return False
                return check
            return UNKNOWN
        if isinstance(node, ast.Dict):
            pairs = [
                (self.eval(key, module, env), self.eval(value, module, env))
                for key, value in zip(node.keys, node.values)
            ]
            keys = container_keys([key for key, _ in pairs])
            values = [value for _, value in pairs]
            if UNKNOWN not in keys and len(keys) <= VALUE_LIMIT:
                return Container(dict(zip(keys, values)))
            return UNKNOWN
        if isinstance(node, ast.Call):
            fn = self.eval(node.func, module, env)
            args = []
            unknown_positional = False
            for arg in node.args:
                if isinstance(arg, ast.Starred):
                    value = self.eval(arg.value, module, env)
                    items = sequence(value)
                    if items is None or len(args) + len(items) > VALUE_LIMIT:
                        unknown_positional = True
                        self.invalidate(value)
                    else:
                        args.extend(items)
                else:
                    args.append(self.eval(arg, module, env))
            kwargs = {}
            duplicate_keywords = False
            for kw in node.keywords:
                value = self.eval(kw.value, module, env)
                expanded = self.keyword_values(value) if kw.arg is None else None
                if expanded is not None:
                    duplicate_keywords |= bool(
                        (expanded.keys() & kwargs.keys()) - {None}
                    )
                    kwargs.update(expanded)
                else:
                    duplicate_keywords |= kw.arg is not None and kw.arg in kwargs
                    kwargs[kw.arg] = value
            if duplicate_keywords:
                self.diagnostic("unsupported call binding", module, node)
                return UNKNOWN
            if unknown_positional:
                self.invalidate_arguments(args, kwargs)
                if isinstance(fn, Builtin) and fn.name == "http":
                    return self.call(fn, [UNKNOWN], kwargs, module, node)
                if isinstance(fn, Function):
                    self.invalidate(fn)
                    self.diagnostic("dynamic positional arguments", module, node)
                return UNKNOWN
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "dict"
                and "dict" not in env
                and "dict" not in self.names[module]
                and not args
                and None not in kwargs
                and len(kwargs) <= VALUE_LIMIT
            ):
                return Container(kwargs)
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and fn is UNKNOWN
                and "getattr" not in env
                and "getattr" not in self.names[module]
                and len(args) >= 2
                and isinstance(args[1], Text)
            ):
                return self.attribute(args[0], args[1].value)
            return self.call(
                fn,
                args,
                kwargs,
                module,
                node,
                guards=env.get(RESPONSE_GUARDS, frozenset()),
            )
        if isinstance(node, ast.JoinedStr):
            values = [self.eval(part, module, env) for part in node.values]
            if all(isinstance(value, Text) for value in values):
                if sum(len(value.value) for value in values) > TEXT_LIMIT or any(
                    "?" in value.value
                    or "#" in value.value
                    or (_option_text(value.value) and not _route_insertion(value))
                    for part, value in zip(node.values, values)
                    if isinstance(part, ast.FormattedValue)
                ):
                    return UNKNOWN
                return Text(
                    "".join(value.value for value in values),
                    tuple(
                        sorted({site for value in values for site in value.templates})
                    ),
                    "".join(
                        "{value}"
                        if isinstance(part, ast.FormattedValue)
                        and value.value
                        and not value.api_version
                        else value.value
                        for part, value in zip(node.values, values)
                    ),
                    route_safe=not self.projection
                    or all(
                        _route_insertion(value)
                        for part, value in zip(node.values, values)
                        if isinstance(part, ast.FormattedValue)
                    ),
                    assembled=True,
                )
            return UNKNOWN
        if (
            isinstance(node, ast.FormattedValue)
            and node.conversion == -1
            and node.format_spec is None
        ):
            value = self.eval(node.value, module, env)
            if type(value) is int and abs(value) <= VALUE_LIMIT:
                return Text(str(value), (self.site(module, node),))
            return value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = (
                self.eval(node.left, module, env),
                self.eval(node.right, module, env),
            )
            if isinstance(left, Text) and isinstance(right, Text):
                if len(left.value) + len(right.value) > TEXT_LIMIT or (
                    not isinstance(node.right, ast.Constant)
                    and ("?" in right.value or "#" in right.value)
                ):
                    return UNKNOWN
                return Text(
                    left.value + right.value,
                    tuple(sorted(set(left.templates + right.templates))),
                    route_safe=left.route_safe
                    and right.route_safe
                    and (
                        not self.projection
                        or (
                            (_option_text(left.value) or _option_text(right.value))
                            and _route_insertion(left)
                            and _route_insertion(right)
                        )
                    ),
                )
            if all(
                isinstance(value, Container)
                and isinstance(value.values, list)
                and value.valid
                for value in (left, right)
            ):
                values = left.values + right.values
                return Container(values) if len(values) <= VALUE_LIMIT else UNKNOWN
            if isinstance(left, tuple) and isinstance(right, tuple):
                return (
                    left + right if len(left) + len(right) <= VALUE_LIMIT else UNKNOWN
                )
            return UNKNOWN
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items = tuple(self.eval(item, module, env) for item in node.elts)
            if len(items) > VALUE_LIMIT or isinstance(node, ast.Set):
                return UNKNOWN
            return Container(list(items)) if isinstance(node, ast.List) else items
        if isinstance(node, ast.Lambda):
            return Function(module, node, closure=env)
        if isinstance(node, ast.IfExp):
            cond = known_truth(self.eval(node.test, module, env))
            if cond is not UNKNOWN:
                return self.eval(node.body if cond else node.orelse, module, env)
            with self.uncertain_flow():
                a = self.eval(node.body, module, env)
                b = self.eval(node.orelse, module, env)
            return a if isinstance(a, Text) and a == b else UNKNOWN
        if isinstance(node, ast.BoolOp):
            unknown = False
            val = UNKNOWN
            for item in node.values:
                if unknown:
                    with self.uncertain_flow():
                        val = self.eval(item, module, env)
                else:
                    val = self.eval(item, module, env)
                truth = known_truth(val)
                if truth is not UNKNOWN:
                    if truth == isinstance(node.op, ast.Or):
                        return UNKNOWN if unknown else val
                else:
                    unknown = True
            return UNKNOWN if unknown else val
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            val = self.eval(node.operand, module, env)
            if isinstance(val, StatusCheck):
                return StatusCheck(val.response, not val.equal)
            return not val if isinstance(val, bool) else UNKNOWN
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            val = self.eval(node.operand, module, env)
            return -val if type(val) is int else UNKNOWN
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
            local = env.copy()
            for generator in node.generators:
                if sequence(self.eval(generator.iter, module, local)) == ():
                    return UNKNOWN
                self.assign(generator.target, UNKNOWN, local, module)
                if any(
                    self.eval(cond, module, local) is False for cond in generator.ifs
                ):
                    return UNKNOWN
            for child in (
                [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            ):
                with self.uncertain_flow():
                    self.eval(child, module, local)
            return UNKNOWN
        if isinstance(node, ast.GeneratorExp):
            self.diagnostic("generator expression", module, node)
            return UNKNOWN
        if isinstance(node, ast.Yield):
            self.diagnostic("unsupported yield", module, node)
            return UNKNOWN
        if node is not None:
            for child in ast.iter_child_nodes(node):
                self.eval(child, module, env)
        return UNKNOWN

    def keyword_values(self, value):
        if (
            isinstance(value, Container)
            and value.valid
            and isinstance(value.values, dict)
        ):
            if all(isinstance(key, str) for key in value.values):
                return value.values
        return value if self.projection and isinstance(value, dict) else None

    def container_call(self, owner, name, args, kwargs):
        if not owner.valid:
            return UNKNOWN
        values = owner.values
        if not kwargs and isinstance(values, dict) and 1 <= len(args) <= 2:
            key = container_keys(args[:1])[0]
            if key is not UNKNOWN:
                default = args[1] if len(args) == 2 else None
                if name == "get":
                    return values.get(key, default)
                if name == "setdefault":
                    if key not in values:
                        self.store(owner, key, default)
                    return values.get(key, UNKNOWN) if owner.valid else UNKNOWN
        if (
            not self.uncertain
            and not kwargs
            and isinstance(values, list)
            and name == "append"
            and len(args) == 1
            and len(values) < VALUE_LIMIT
        ):
            values.append(args[0])
            return None
        self.invalidate(owner)
        for value in args:
            self.invalidate(value)
        return UNKNOWN

    def call(self, fn, args, kwargs, module, node, *, guards=frozenset()):
        if self.projection and isinstance(fn, Choices):
            return self.call_variants(fn, args, kwargs, module, node, guards)
        if isinstance(fn, Function):
            self.chain.append(self.site(module, node))
            try:
                return self.invoke(fn, args, kwargs, guards=guards)
            finally:
                self.chain.pop()
        if isinstance(fn, Builtin):
            if fn.name == "container method":
                owner, name = fn.receiver
                return self.container_call(owner, name, args, kwargs)
            if fn.name in {"response json", "response method"}:
                if fn.name == "response json" and not args and not kwargs:
                    return ResponseField(fn.receiver, "body")
                self.invalidate(fn.receiver)
                self.invalidate_arguments(args, kwargs)
                return UNKNOWN
            if fn.name == "super" and not args and not kwargs:
                return Builtin("super instance", fn.receiver)
            if fn.name == "format":
                return _format(fn.receiver, args, kwargs, self.projection)
            if fn.name == "option lower" and not args and not kwargs:
                return replace(fn.receiver, value=fn.receiver.value.lower())
            if (
                fn.name == "pytest getoption"
                and len(args) == 1
                and not kwargs
                and isinstance(args[0], Text)
                and args[0].value in self.string_options
            ):
                return Text(OPTION_TEXT, (self.site(module, node),))
            if (
                fn.name == "parsed strftime"
                and len(args) == 1
                and not kwargs
                and isinstance(args[0], Text)
                and NUMERIC_DATE_FORMAT.fullmatch(args[0].value)
            ):
                parsed, sites = fn.receiver
                fmt = args[0].value
                sites += (self.site(module, node),)
                if parsed is None and "%" in fmt:
                    return Text(SYMBOLIC_SEGMENT, sites, date_format=fmt)
                return Text(parsed.strftime(fmt) if parsed is not None else fmt, sites)
            if fn.name == "keyword mutation":
                name, values = fn.receiver
                if name == "update" and not args:
                    values.update(kwargs)
                elif name not in {"pop", "clear"}:
                    # Do not let an unmodeled update hide a possible params key.
                    values[None] = UNKNOWN
                return UNKNOWN
            if fn.name == "http":
                if self.replaying:
                    return UNKNOWN
                text = args[0] if args else kwargs.get("url")
                self.invalidate_arguments(args, kwargs)
                if self.response_entry and not (
                    isinstance(text, Text) and RESPONSE_NAME in text.value
                ):
                    return self.response(fn.receiver, text, args, kwargs, module, node)
                if self.projection:
                    # Session.get accepts params as the second positional argument.
                    self.record_steve(
                        fn.receiver,
                        text,
                        bool({None, "params"} & kwargs.keys()) or len(args) > 1,
                        module,
                        node,
                    )
                else:
                    if (
                        isinstance(text, Text)
                        and _option_text(text.value)
                        and ({None, "params"} & kwargs.keys() or len(args) > 1)
                    ):
                        text = UNKNOWN
                    self.record(fn.receiver, text, module, node)
                return self.response(fn.receiver, text, args, kwargs, module, node)
            if fn.name == "version dispatch":
                self.diagnostic("manager version dispatch", module, node)
            if fn.name == "submit" and args and isinstance(args[0], Function):
                self.call(args[0], args[1:], kwargs, module, node)
            return UNKNOWN
        if isinstance(fn, Symbol):
            if fn.name == API:
                return Instance(API)
            if self.projection and self.model_class(fn):
                return self.construct_model(fn, args, kwargs)
            if (
                fn.name == "urllib.parse.urljoin"
                and len(args) == 2
                and args[0] is BASE_URL
            ):
                return args[1]
            if fn.name == "pytest.request.getfixturevalue":
                if (
                    args
                    and isinstance(args[0], Text)
                    and args[0].value in self.fixtures
                ):
                    return self.fixture(args[0].value)
                self.diagnostic("dynamic fixture reference", module, node)
            if (
                fn.name == "pytest.request.addfinalizer"
                and args
                and isinstance(args[0], Function)
                and isinstance(args[0].node, ast.FunctionDef)
            ):
                self.deferred.append(
                    (
                        args[0],
                        args[0].node.body,
                        args[0].closure or {},
                        tuple(self.chain),
                        self.fixture_context,
                    )
                )
                return UNKNOWN
            if fn.name == "concurrent.futures.ThreadPoolExecutor":
                return Builtin("executor")
            if fn.name == "types.SimpleNamespace" and not args and None not in kwargs:
                return Builtin("namespace", kwargs)
            if fn.name in ("datetime.datetime.now", "datetime.datetime.utcnow"):
                return Symbol("static_datetime")
            if (
                fn.name == "datetime.datetime.strptime"
                and len(args) == 2
                and not kwargs
                and all(isinstance(arg, Text) for arg in args)
            ):
                source, fmt = args
                if NUMERIC_DATE_FORMAT.fullmatch(fmt.value) and "%" in fmt.value:
                    try:
                        sample = (
                            datetime(2004, 12, 31, 23, 58, 59, 123456).strftime(
                                fmt.value
                            )
                            if source.date_format == fmt.value
                            else source.value
                        )
                        parsed = datetime.strptime(sample, fmt.value)
                    except (ValueError, OverflowError, re.error):
                        return UNKNOWN
                    sites = source.templates + (self.site(module, node),)
                    return Builtin(
                        "parsed datetime",
                        (None if source.date_format else parsed, sites),
                    )
            if (
                fn.name == "static_datetime.strftime"
                and len(args) == 1
                and not kwargs
                and isinstance(args[0], Text)
            ):
                fmt = args[0].value
                if NUMERIC_DATE_FORMAT.fullmatch(fmt) and "%" in fmt:
                    return Text(
                        SYMBOLIC_SEGMENT, (self.site(module, node),), date_format=fmt
                    )
                if SEGMENT.fullmatch(fmt) and fmt not in (".", ".."):
                    return Text(fmt)
            if fn.name in (
                "subprocess.run",
                "subprocess.check_output",
                "subprocess.Popen",
            ):
                self.diagnostic("external process", module, node)
        self.invalidate_arguments(args, kwargs)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr in self.managers or any(
                isinstance(part, ast.Attribute) and part.attr in self.managers
                for part in ast.walk(node.func)
            ):
                self.diagnostic("unresolved receiver or call", module, node)
        return UNKNOWN

    def call_variants(self, fn, args, kwargs, module, node, guards):
        """Only retain projected operations common to every manager alternative."""
        outer_hits, outer_unplaced = self.result.steve, self.result.unplaced_steve
        runs, unplaced, values = [], [], []
        try:
            for member in fn.values:
                self.result.steve, self.result.unplaced_steve = {}, {}
                values.append(
                    self.call(member, args, kwargs, module, node, guards=guards)
                )
                runs.append(self.result.steve_evidence())
                unplaced.append(self.result.unplaced_steve)
        finally:
            self.result.steve, self.result.unplaced_steve = outer_hits, outer_unplaced
        common = set(runs[0]).intersection(*runs[1:])
        for method, path, steve_path in common:
            key = method, path, steve_path
            entries = outer_hits.setdefault((method, path), {}).setdefault(
                steve_path, set()
            )
            entries.update(*(run[key] for run in runs))
        for run in runs:
            for method, path, steve_path in run.keys() - common:
                key = method, steve_path, "manager variants disagree on operation"
                outer_unplaced.setdefault(key, set()).update(
                    run[(method, path, steve_path)]
                )
        for run in unplaced:
            for key, entries in run.items():
                outer_unplaced.setdefault(key, set()).update(entries)
        if all(isinstance(v, Builtin) and v.name == "model instance" for v in values):
            fields = [v.receiver[1] for v in values]
            return Builtin(
                "model instance",
                (
                    None,
                    {
                        key: value
                        for key, value in fields[0].items()
                        if all(
                            key in other and other[key] == value for other in fields[1:]
                        )
                    },
                ),
            )
        first = values[0]
        return (
            first
            if isinstance(first, Text) and all(v == first for v in values)
            else UNKNOWN
        )

    def record_steve(self, method, text, has_params, module, node):
        if not isinstance(text, Text):
            return
        result = _steve_match(method, text, self.steve_index, has_params)
        if result is None:
            return
        identity, path, reason = result
        evidence = self.evidence(module, node, text.templates)
        if identity:
            self.result.steve.setdefault(identity, {}).setdefault(path, set()).add(
                evidence
            )
        else:
            self.result.unplaced_steve.setdefault((method, path, reason), set()).add(
                evidence
            )

    @staticmethod
    def native_item_selector(parts):
        """Item-only text cannot stand in for route structure or namespace."""
        if not any(_item_text(part) for part in parts):
            return True
        prefix = {"api": 2, "apis": 3}.get(parts[0])
        if not prefix or any(_item_text(part) for part in parts[:-1]):
            return False
        if _option_text(parts[-1]) and (
            not _nonempty_item(parts[-1])
            or not all(SEGMENT.fullmatch(part) for part in parts[:-1])
        ):
            return False
        tail = parts[prefix:]
        return len(tail) == 2 or (len(tail) == 4 and tail[0] == "namespaces")

    def response(self, method, text, args, kwargs, module, node):
        if (
            not self.response_statuses
            or method not in {"GET", "POST"}
            or not isinstance(text, Text)
            or not text.route_safe
            or text.value.startswith("//")
            or len(args) > 1
            or (args and "url" in kwargs)
            or kwargs.keys() - {"url", "json", "data", "timeout"}
            or "?" in text.value
            or "#" in text.value
        ):
            return UNKNOWN
        route = "/" + text.value.lstrip("/")
        if route.endswith("/") and text.masked.endswith("/"):
            route = route[:-1]
        parts = _parts(route)
        if route.endswith("/") or not all(
            part not in {".", ".."}
            and (SEGMENT.fullmatch(part) or _symbolic_part(part))
            for part in parts
        ):
            return UNKNOWN
        if parts[:2] == ["v1", "harvester"] or parts[:1] == ["v1"]:
            offset = 2 if parts[:2] == ["v1", "harvester"] else 1
            if method != "POST" or len(parts) != offset + 2:
                return UNKNOWN
            group, _, resource = parts[offset].rpartition(".")
            if group != "harvesterhci.io" or resource in STEVE_CUSTOM_RESOURCES:
                return UNKNOWN
            result = _steve_match(method, text, self.response_steve_index, False)
            identity = result[0] if result is not None else None
        elif self.native_item_selector(parts):
            identity, _ = _match(method, route, self.identities)
        else:
            return UNKNOWN
        status = self.response_statuses.get(identity)
        return Response(status, self.site(module, node)) if status else UNKNOWN

    def record(self, method, text, module, node):
        """Classify a request at a verified Harvester HTTP call site."""

        def unresolved_request(reason):
            self.result.unresolved[(method, reason)].add(self.evidence(module, node))

        if not isinstance(text, Text):
            unresolved_request("dynamic request path")
            return
        # Keep query parameters and external URL details out of both reports.
        path = self.path_only(text.value)
        if path.startswith("//") or "://" in path:
            unresolved_request("absolute request URL")
            return
        route = "/" + path.lstrip("/")
        # Only a final empty formatting slot may be normalized to a collection.
        if route.endswith("/") and text.masked.endswith("/"):
            route = route[:-1]
        parts = _parts(route)
        if (
            route.endswith("/")
            or not all(SEGMENT.fullmatch(p) or _symbolic_part(p) for p in parts)
            or any(p in (".", "..") for p in parts)
            or (parts[0] in {"api", "apis"} and not self.native_item_selector(parts))
            or (
                _option_text(text.value)
                and (
                    parts[0] not in {"api", "apis"}
                    or path != text.value
                    or not text.route_safe
                )
            )
        ):
            unresolved_request("unsupported route shape")
            return
        match, ambiguous = _match(method, route, self.identities)
        if ambiguous:
            unresolved_request("ambiguous OpenAPI route")
            return
        evidence = self.evidence(module, node, text.templates)
        if match:
            self.result.matched[match].add(evidence)
        else:
            safe_path = self.outside_path(parts, text)
            if safe_path is None:
                unresolved_request("unsupported symbolic route")
                return
            self.result.outside[(method, safe_path)].add(evidence)

    def outside_path(self, parts, text):
        """Publish structural routes, never concrete namespace/item arguments."""
        masked = _parts(self.path_only(text.masked)) if text.masked else []
        # Standard Kubernetes collection/item routes can also arrive as direct literals.
        offset = 2 if parts[0] == "api" else 3 if parts[0] == "apis" else 0
        if offset and len(parts) > offset:
            if masked and len(parts) != len(masked):
                return None
            namespaced = len(parts) > offset + 2 and parts[offset] == "namespaces"
            resource = offset + 2 if namespaced else offset
            structural = list(range(offset)) + [resource]
            if len(parts) not in (resource + 1, resource + 2) or not all(
                SEGMENT.fullmatch(parts[i]) and (not masked or masked[i] == parts[i])
                for i in structural
            ):
                return None
            safe = parts.copy()
            if namespaced:
                safe[offset + 1] = "{namespace}"
            if len(safe) == resource + 2:
                safe[-1] = "{name}"
            return "/" + "/".join(safe)
        prefix = 3 if parts[:2] == ["v1", "harvester"] else 2
        if (
            len(masked) == len(parts) >= prefix
            and all(SEGMENT.fullmatch(part) for part in masked[:prefix])
            and all(
                SEGMENT.fullmatch(p) or PLACEHOLDER.fullmatch(p)
                for p in masked[prefix:]
            )
        ):
            return "/" + "/".join(masked)
        # Literal versioned single-resource routes (e.g. direct API helpers).
        # Preserve only the structural prefix/resource; an item is never published literally.
        if (
            not masked
            and len(parts) in (2, 3)
            and (
                re.fullmatch(r"v[0-9]+(?:-[a-z]+)?", parts[0])
                and SEGMENT.fullmatch(parts[1])
            )
        ):
            return "/" + "/".join(parts[:2] + (["{name}"] if len(parts) == 3 else []))
        return None

    @staticmethod
    def path_only(value):
        return re.split(r"[?#]", value, maxsplit=1)[0]

    def validate(self):
        if (
            not self.result.test_count
            or not self.result.matched.keys() <= self.identities
            or not self.result.steve.keys() <= self.identities
        ):
            raise ScanError(
                "No tests found or scan matches escaped the OpenAPI inventory"
            )
        if self.result.outside.keys() & self.identities:
            raise ScanError("Out-of-scope operation overlaps an OpenAPI identity")
        if any(
            method != method.upper() or method.lower() not in VERBS
            for method, _ in self.result.unresolved
        ):
            raise ScanError("Unresolved HTTP request has an invalid method")
        indexed = {file: self.modules[module] for module, file in self.files.items()}
        call_lines = {
            file: {node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call)}
            for file, tree in indexed.items()
        }
        anchors = {
            file: {node.lineno for node in ast.walk(tree) if hasattr(node, "lineno")}
            for file, tree in indexed.items()
        }
        http_sections = (
            self.result.matched,
            self.result.outside,
            self.result.unresolved,
            self.result.steve_evidence(),
            self.result.unplaced_steve,
        )
        for section in (*http_sections, self.result.scan_diagnostics):
            for values in section.values():
                if not values or any(
                    not item.chain
                    or item.phase not in ("setup", "call", "teardown")
                    or item.chain[0].file != item.test.split("::", 1)[0]
                    or any(
                        site.line not in anchors.get(site.file, ())
                        for site in item.chain + item.templates
                    )
                    for item in values
                ):
                    raise ScanError("Invalid static scan evidence")
        for section in http_sections:
            if any(
                item.chain[-1].line not in call_lines[item.chain[-1].file]
                for values in section.values()
                for item in values
            ):
                raise ScanError("Static operation is missing a source HTTP call")


def scan_tests(root, operations):
    """Read and scan the repository without importing the client or test modules."""
    operations = tuple(operations)
    result = Scanner(root, operations).scan()
    projected = Scanner(root, operations, projection=True).scan()
    if result.source_digest != projected.source_digest:
        raise ScanError("Scan sources changed during Steve projection")
    result.steve = projected.steve
    result.unplaced_steve = projected.unplaced_steve
    return result
