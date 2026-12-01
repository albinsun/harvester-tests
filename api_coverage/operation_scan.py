"""Bounded, source-only analysis of pytest calls to the Harvester API client."""

import ast
import hashlib
import re
import string
import tokenize
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path


UNKNOWN = object()
DYNAMIC = object()
BASE_URL = object()
SESSION = object()
PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
SEGMENT = re.compile(r"[A-Za-z0-9_.~-]+")
VERBS = frozenset("get post put patch delete head options trace".split())
API = "harvester_api.api.HarvesterAPI"
MANAGER = "harvester_api.managers.base.BaseManager"


class ScanError(ValueError):
    """The scan could not produce a consistent result."""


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
    source_digest: str
    test_count: int
    total: int

    @property
    def summary(self):
        count = len(self.matched)
        return f"Static operation coverage: {count}/{self.total} ({count / self.total:.1%})"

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
            "schema_version": 1,
            "mode": "static",
            "source_sha256": self.source_digest,
            "openapi_sha256": spec_digest,
            "tests_analyzed": self.test_count,
            "matched_count": len(self.matched),
            "operation_count": self.total,
            "matched": rows(self.matched, ("method", "path")),
            "out_of_scope": rows(self.outside, ("method", "path")),
            "unresolved": rows(self.unresolved, ("reason",)),
        }


@dataclass(frozen=True)
class Text:
    value: str
    templates: tuple = ()
    masked: str = ""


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
        if all(PLACEHOLDER.fullmatch(want) or PLACEHOLDER.fullmatch(got) or want == got
               for want, got in zip(expected, parts)):
            definite = all(PLACEHOLDER.fullmatch(want) or want == got
                           for want, got in zip(expected, parts))
            possible.append((sum(not PLACEHOLDER.fullmatch(p) for p in expected), path, definite))
    if not possible:
        return None, False
    best = max(score for score, _, _ in possible)
    paths = [(path, definite) for score, path, definite in possible if score == best]
    return ((method, paths[0][0]), False) if len(paths) == 1 and paths[0][1] else (None, True)


def _format(text, args, kwargs):
    """Interpret simple positional/keyword formatting without executing Python code."""
    if text.masked and not args and set(kwargs) == {"API_VERSION"}:
        version = kwargs["API_VERSION"]
        if not isinstance(version, Text):
            return UNKNOWN
        return Text(
            text.value.replace("{API_VERSION}", version.value),
            text.templates,
            text.masked.replace("{API_VERSION}", version.value),
        )
    output = []
    masked = []
    auto = 0
    origins = set(text.templates)
    try:
        for literal, field, spec, conversion in string.Formatter().parse(text.value):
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
            if value is UNKNOWN:
                replacement = "{?" + (field if field.isidentifier() else "value") + "}"
            elif isinstance(value, Text):
                replacement = value.value
                origins.update(value.templates)
            else:
                return UNKNOWN
            output.append(replacement)
            key = field if field.isidentifier() else "value"
            masked.append(
                "{" + key + "}"
                if replacement and text.templates and key != "API_VERSION"
                else replacement
            )
    except (ValueError, IndexError):
        return UNKNOWN
    value = "".join(output)
    return Text(
        value, tuple(sorted(origins)), "".join(masked) if text.templates else ""
    )


class Scanner:
    """Index source symbols and interpret a bounded subset of reachable statements."""

    def __init__(self, root, operations):
        self.root = Path(root)
        self.identities = {(op.method, op.path) for op in operations}
        if not self.identities:
            raise ScanError("Static scan requires at least one OpenAPI operation")
        self.modules = {}
        self.files = {}
        self.names = {}
        self.classes = {}
        self.plugins = {}
        self.digest = hashlib.sha256()
        self.result = ScanResult(
            defaultdict(set),
            defaultdict(set),
            defaultdict(set),
            "",
            0,
            len(self.identities),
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
        return Text(node.value) if isinstance(node.value, str) else node.value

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
        for stmt in cls.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == attr:
                return Function(module, stmt, receiver)
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant):
                if any(isinstance(t, ast.Name) and t.id == attr for t in stmt.targets):
                    value = self.constant(stmt.value)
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
                return {
                    kw.arg: self.constant(kw.value)
                    for kw in getattr(decorator, "keywords", [])
                    if isinstance(kw.value, ast.Constant)
                }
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
        self.versioned = {
            item.name
            for item in self.managers.values()
            if item.versioned
            and any(
                other != item.name and self.subclass(other, item.name)
                for other in self.classes
            )
        }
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

    def test(self, module, node, cls=None):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not (
            node.name.startswith("test_")
            and self.fixture_info(Function(module, node)) is None
        ):
            return
        self.result.test_count += 1
        self.test_name = "::".join(
            [self.files[module]] + ([cls.name] if cls else []) + [node.name]
        )
        self.chain = [self.site(module, node)]
        self.phase = "call"
        self.active = set()
        self.fixtures = self.fixture_registry(module, cls)
        self.fixture_values = {}
        self.budget = 5000
        self.deferred = []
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
        for marker in markers:
            if isinstance(marker, ast.Call) and self.reference(
                marker.func, module
            ) == Symbol("pytest.mark.usefixtures"):
                for arg in marker.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        self.fixture(arg.value)
                    else:
                        self.unresolved("dynamic usefixtures", module, marker)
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
        for function, body, env, chain in reversed(self.deferred):
            self.phase, self.chain = "teardown", list(chain)
            self.block(body, function.module, env)

    def fixture(self, name):
        if name == "request":
            return Symbol("pytest.request")
        if name in self.fixture_values:
            return self.fixture_values[name]
        if name not in self.fixtures:
            return UNKNOWN
        function, _ = self.fixtures[name]
        self.fixture_values[name] = UNKNOWN
        previous = self.phase
        self.phase = "setup"
        self.chain.append(self.site(function.module, function.node))
        try:
            args = (
                function.node.args.posonlyargs
                + function.node.args.args
                + function.node.args.kwonlyargs
            )
            if function.receiver is not None:
                args = args[1:]
            value = self.invoke(
                function,
                [],
                {arg.arg: self.fixture(arg.arg) for arg in args},
                fixture=True,
            )
            self.fixture_values[name] = value
            return value
        finally:
            self.chain.pop()
            self.phase = previous

    def unresolved(self, reason, module, node):
        self.result.unresolved[(reason,)].add(
            Evidence(
                self.test_name,
                self.phase,
                tuple(self.chain + [self.site(module, node)]),
            )
        )

    def invoke(self, function, args, kwargs, fixture=False):
        node = function.node
        if isinstance(node, ast.AsyncFunctionDef):
            self.unresolved("async function", function.module, node)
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
            self.unresolved("recursion or analysis budget", function.module, node)
            return UNKNOWN
        sig = node.args
        parameters = sig.posonlyargs + sig.args
        env = dict(function.closure or {})
        actual = ([function.receiver] if function.receiver is not None else []) + args
        if len(actual) > len(parameters) and sig.vararg is None:
            self.unresolved("unsupported call binding", function.module, node)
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
        for parameter, default in zip(sig.kwonlyargs, sig.kw_defaults):
            env[parameter.arg] = kwargs.get(
                parameter.arg, self.eval(default, function.module, {}) if None not in kwargs
                else UNKNOWN
            )
        self.active.add(token)
        try:
            for i, stmt in enumerate(node.body):
                if (
                    fixture
                    and isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Yield)
                ):
                    value = self.eval(stmt.value.value, function.module, env)
                    following = i + 1
                    self.deferred.append((function, node.body[following:], env, tuple(self.chain)))
                    return value
                if fixture and isinstance(stmt, ast.Try) and not stmt.handlers and stmt.finalbody:
                    yields = [j for j, part in enumerate(stmt.body)
                              if isinstance(part, ast.Expr) and isinstance(part.value, ast.Yield)]
                    if len(yields) == 1:
                        boundary = yields[0]
                        stopped, value = self.block(stmt.body[:boundary], function.module, env)
                        if stopped:
                            self.block(stmt.finalbody, function.module, env)
                            return value
                        value = self.eval(stmt.body[boundary].value.value, function.module, env)
                        following = boundary + 1
                        self.deferred.append((function, stmt.body[following:] + stmt.finalbody,
                                              env, tuple(self.chain)))
                        return value
                stopped, value = self.statement(stmt, function.module, env)
                if stopped:
                    return value
            return UNKNOWN
        finally:
            self.active.remove(token)

    def assign(self, target, value, env):
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.assign(item, UNKNOWN, env)

    def block(self, body, module, env):
        for stmt in body:
            stopped, value = self.statement(stmt, module, env)
            if stopped:
                return stopped, value
        return False, UNKNOWN

    def statement(self, stmt, module, env):
        if isinstance(stmt, ast.Return):
            return True, self.eval(stmt.value, module, env)
        if isinstance(stmt, (ast.Raise, ast.Break, ast.Continue)):
            return True, UNKNOWN
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            env[stmt.name] = Function(module, stmt, closure=env)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            value = self.eval(stmt.value, module, env)
            for target in (
                stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            ):
                self.assign(target, value, env)
        elif isinstance(stmt, ast.If):
            test = self.eval(stmt.test, module, env)
            if isinstance(test, (bool, int, Text, tuple)) or test is None:
                return self.block(
                    stmt.body
                    if (test.value if isinstance(test, Text) else test)
                    else stmt.orelse,
                    module,
                    env,
                )
            left, right = env.copy(), env.copy()
            a, av = self.block(stmt.body, module, left)
            b, bv = self.block(stmt.orelse, module, right)
            if a and not b:
                env.update(right)
            elif b and not a:
                env.update(left)
            else:
                for key in left.keys() | right.keys():
                    lv, rv = left.get(key, UNKNOWN), right.get(key, UNKNOWN)
                    env[key] = (
                        lv
                        if lv is rv
                        or (isinstance(lv, (Text, Instance, Symbol)) and lv == rv)
                        else UNKNOWN
                    )
            return a and b, av if av is bv or isinstance(
                av, Instance
            ) and av == bv else UNKNOWN
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                value = self.eval(item.context_expr, module, env)
                self.assign(item.optional_vars, value, env)
            return self.block(stmt.body, module, env)
        elif isinstance(stmt, (ast.For, ast.While, ast.Try)):
            self.flow(stmt, module, env)
        elif isinstance(stmt, ast.Expr):
            self.eval(stmt.value, module, env)
        elif isinstance(stmt, ast.Assert):
            if self.eval(stmt.test, module, env) is False:
                return True, UNKNOWN
        elif not isinstance(stmt, (ast.Pass, ast.Import, ast.ImportFrom)):
            self.unresolved("unsupported statement", module, stmt)
            for child in ast.walk(stmt):
                if isinstance(child, ast.Name) and isinstance(
                    child.ctx, (ast.Store, ast.Del)
                ):
                    env[child.id] = UNKNOWN
        return False, UNKNOWN

    def flow(self, stmt, module, env):
        if isinstance(stmt, ast.For):
            iterable = self.eval(stmt.iter, module, env)
            if iterable == ():
                self.block(stmt.orelse, module, env)
                return
            local = env.copy()
            self.assign(stmt.target, UNKNOWN, local)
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
            self.unresolved("nested fixture yield", module, stmt)
            env.update(dict.fromkeys(assigned, UNKNOWN))
            return
        self.block(stmt.body, module, local)
        for handler in getattr(stmt, "handlers", []):
            self.block(handler.body, module, local.copy())
        self.block(stmt.orelse, module, local.copy())
        self.block(getattr(stmt, "finalbody", []), module, local.copy())
        env.update(dict.fromkeys(assigned, UNKNOWN))

    def attribute(self, value, attr):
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
            if value.versioned and value.name in self.versioned:
                return Builtin("version dispatch")
            return self.member(value, attr)
        if isinstance(value, Symbol):
            return self.symbol(Symbol(f"{value.name}.{attr}"))
        if isinstance(value, Text) and attr == "format":
            return Builtin("format", value)
        if value is SESSION and attr in VERBS:
            return Builtin("http", attr.upper())
        if isinstance(value, Builtin) and value.name == "executor" and attr == "submit":
            return Builtin("submit")
        return UNKNOWN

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
        if isinstance(node, ast.Call):
            fn = self.eval(node.func, module, env)
            args = [self.eval(arg, module, env) for arg in node.args]
            kwargs = {kw.arg: self.eval(kw.value, module, env) for kw in node.keywords}
            if any(isinstance(arg, ast.Starred) for arg in node.args) and isinstance(
                fn, Function
            ):
                self.unresolved("dynamic positional arguments", module, node)
                return UNKNOWN
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and fn is UNKNOWN
                and len(args) >= 2
                and isinstance(args[1], Text)
            ):
                return self.attribute(args[0], args[1].value)
            return self.call(fn, args, kwargs, module, node)
        if isinstance(node, ast.JoinedStr):
            values = [self.eval(part, module, env) for part in node.values]
            if all(isinstance(value, Text) for value in values):
                return Text(
                    "".join(value.value for value in values),
                    tuple(
                        sorted({site for value in values for site in value.templates})
                    ),
                )
            return UNKNOWN
        if (
            isinstance(node, ast.FormattedValue)
            and node.conversion == -1
            and node.format_spec is None
        ):
            return self.eval(node.value, module, env)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = (
                self.eval(node.left, module, env),
                self.eval(node.right, module, env),
            )
            if isinstance(left, Text) and isinstance(right, Text):
                return Text(
                    left.value + right.value,
                    tuple(sorted(set(left.templates + right.templates))),
                )
            return UNKNOWN
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return tuple(self.eval(item, module, env) for item in node.elts)
        if isinstance(node, ast.Lambda):
            return Function(module, node, closure=env)
        if isinstance(node, ast.IfExp):
            cond = self.eval(node.test, module, env)
            if isinstance(cond, bool):
                return self.eval(node.body if cond else node.orelse, module, env)
            a, b = (
                self.eval(node.body, module, env),
                self.eval(node.orelse, module, env),
            )
            return a if isinstance(a, Text) and a == b else UNKNOWN
        if isinstance(node, ast.BoolOp):
            unknown = False
            val = UNKNOWN
            for item in node.values:
                val = self.eval(item, module, env)
                if isinstance(val, (bool, Text, int, tuple)) or val is None:
                    truth = bool(val.value if isinstance(val, Text) else val)
                    if truth == isinstance(node.op, ast.Or):
                        return UNKNOWN if unknown else val
                else:
                    unknown = True
            return UNKNOWN if unknown else val
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            val = self.eval(node.operand, module, env)
            return not val if isinstance(val, bool) else UNKNOWN
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
            local = env.copy()
            for generator in node.generators:
                if self.eval(generator.iter, module, local) == ():
                    return UNKNOWN
                self.assign(generator.target, UNKNOWN, local)
                if any(
                    self.eval(cond, module, local) is False for cond in generator.ifs
                ):
                    return UNKNOWN
            for child in (
                [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            ):
                self.eval(child, module, local)
            return UNKNOWN
        if isinstance(node, ast.GeneratorExp):
            self.unresolved("generator expression", module, node)
            return UNKNOWN
        if isinstance(node, ast.Yield):
            self.unresolved("unsupported yield", module, node)
            return UNKNOWN
        if node is not None:
            for child in ast.iter_child_nodes(node):
                self.eval(child, module, env)
        return UNKNOWN

    def call(self, fn, args, kwargs, module, node):
        if isinstance(fn, Function):
            self.chain.append(self.site(module, node))
            try:
                return self.invoke(fn, args, kwargs)
            finally:
                self.chain.pop()
        if isinstance(fn, Builtin):
            if fn.name == "format":
                return _format(fn.receiver, args, kwargs)
            if fn.name == "http":
                self.record(
                    fn.receiver, args[0] if args else kwargs.get("url"), module, node
                )
            if fn.name == "version dispatch":
                self.unresolved("manager version dispatch", module, node)
            if fn.name == "submit" and args and isinstance(args[0], Function):
                self.call(args[0], args[1:], kwargs, module, node)
            return UNKNOWN
        if isinstance(fn, Symbol):
            if fn.name == API:
                return Instance(API)
            if (
                fn.name == "urllib.parse.urljoin"
                and len(args) == 2
                and args[0] is BASE_URL
            ):
                return args[1]
            if fn.name == "pytest.request.getfixturevalue":
                if args and isinstance(args[0], Text):
                    return self.fixture(args[0].value)
                self.unresolved("dynamic fixture reference", module, node)
            if (
                fn.name == "pytest.request.addfinalizer"
                and args
                and isinstance(args[0], Function)
            ):
                self.deferred.append(
                    (
                        args[0],
                        args[0].node.body,
                        args[0].closure or {},
                        tuple(self.chain),
                    )
                )
            if fn.name == "concurrent.futures.ThreadPoolExecutor":
                return Builtin("executor")
            if fn.name in ("datetime.datetime.now", "datetime.datetime.utcnow"):
                return Symbol("static_datetime")
            if (
                fn.name == "static_datetime.strftime"
                and args
                and isinstance(args[0], Text)
            ):
                fmt = args[0].value
                if re.fullmatch(r"(?:[A-Za-z0-9_.~-]|%[YymdHMSfz])+", fmt):
                    return Text("{value}")
            if fn.name in (
                "subprocess.run",
                "subprocess.check_output",
                "subprocess.Popen",
            ):
                self.unresolved("external process", module, node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr in self.managers or any(
                isinstance(part, ast.Attribute) and part.attr in self.managers
                for part in ast.walk(node.func)
            ):
                self.unresolved("unresolved receiver or call", module, node)
        return UNKNOWN

    def record(self, method, text, module, node):
        if not isinstance(text, Text):
            self.unresolved("dynamic request path", module, node)
            return
        # Keep query parameters and external URL details out of both reports.
        path = self.path_only(text.value)
        if path.startswith("//") or "://" in path:
            self.unresolved("absolute request URL", module, node)
            return
        route = "/" + path.lstrip("/")
        # Only a final empty formatting slot may be normalized to a collection.
        if route.endswith("/") and text.masked.endswith("/"):
            route = route[:-1]
        parts = _parts(route)
        prefix_known_outside = not any(
            _parts(path)[0] == parts[0] for _, path in self.identities
        )
        if "{?" in route and not prefix_known_outside:
            self.unresolved("dynamic route segment", module, node)
            return
        if prefix_known_outside:
            route = re.sub(r"\{\?([A-Za-z_]\w*)\}", r"{\1}", route)
            parts = _parts(route)
        if (
            route.endswith("/")
            or not all(SEGMENT.fullmatch(p) or PLACEHOLDER.fullmatch(p) for p in parts)
            or any(p in (".", "..") for p in parts)
        ):
            self.unresolved("unsupported route shape", module, node)
            return
        match, ambiguous = _match(method, route, self.identities)
        if ambiguous:
            self.unresolved("ambiguous OpenAPI route", module, node)
            return
        # Canonicalize instance values only for the recognized manager format slots.
        if not match and not text.masked:
            self.unresolved("no source template for unmatched route", module, node)
            return
        evidence = Evidence(
            self.test_name,
            self.phase,
            tuple(self.chain + [self.site(module, node)]),
            text.templates,
        )
        if match:
            self.result.matched[match].add(evidence)
        else:
            route = "/" + self.path_only(text.masked).strip("/")
            if not all(
                SEGMENT.fullmatch(p) or PLACEHOLDER.fullmatch(p) for p in _parts(route)
            ):
                self.unresolved("unsupported symbolic route", module, node)
                return
            self.result.outside[(method, route)].add(evidence)

    @staticmethod
    def path_only(value):
        return re.split(r"[?#](?!\w*\})", value, maxsplit=1)[0]

    def validate(self):
        if (
            not self.result.test_count
            or not self.result.matched.keys() <= self.identities
        ):
            raise ScanError(
                "No tests found or scan matches escaped the OpenAPI inventory"
            )
        if self.result.outside.keys() & self.identities:
            raise ScanError("Out-of-scope operation overlaps an OpenAPI identity")
        indexed = {file: self.modules[module] for module, file in self.files.items()}
        call_lines = {
            file: {node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call)}
            for file, tree in indexed.items()
        }
        anchors = {
            file: {node.lineno for node in ast.walk(tree) if hasattr(node, "lineno")}
            for file, tree in indexed.items()
        }
        for section in (
            self.result.matched,
            self.result.outside,
            self.result.unresolved,
        ):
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
        for section in (self.result.matched, self.result.outside):
            if any(
                item.chain[-1].line not in call_lines[item.chain[-1].file]
                for values in section.values()
                for item in values
            ):
                raise ScanError("Static operation is missing a source HTTP call")


def scan_tests(root, operations):
    """Read and scan the repository without importing the client or test modules."""
    return Scanner(root, operations).scan()
