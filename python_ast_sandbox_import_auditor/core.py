"""Core static AST auditor blocking unsafe imports, dunder gadgets, and exec sinks."""
import ast
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional, Tuple


DEFAULT_SAFE_IMPORTS: FrozenSet[str] = frozenset({
    "collections",
    "dataclasses",
    "datetime",
    "decimal",
    "functools",
    "itertools",
    "json",
    "math",
    "re",
    "statistics",
    "string",
    "typing",
})

BLOCKED_MODULES: FrozenSet[str] = frozenset({
    "os",
    "subprocess",
    "sys",
    "ctypes",
    "socket",
    "shutil",
    "importlib",
    "pickle",
    "cPickle",
    "marshal",
    "pty",
    "fcntl",
    "resource",
    "builtins",
    "__builtin__",
    "pathlib",
    "tempfile",
    "urllib",
    "http",
    "multiprocessing",
    "threading",
    "inspect",
    "gc",
    "code",
    "pdb",
})

BLOCKED_CALLS: FrozenSet[str] = frozenset({
    "__import__",
    "eval",
    "exec",
    "compile",
    "breakpoint",
    "globals",
    "locals",
    "vars",
    "dir",
    "getattr",
    "setattr",
    "delattr",
    "open",
})

BLOCKED_GADGET_ATTRS: FrozenSet[str] = frozenset({
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__closure__",
    "__mro__",
    "__bases__",
    "__base__",
    "__class__",
    "__dict__",
    "__import__",
    "__loader__",
    "__spec__",
    "gi_frame",
    "gi_code",
    "cr_frame",
    "ag_frame",
    "f_back",
    "f_globals",
    "f_locals",
    "f_builtins",
    "func_globals",
})


@dataclass(frozen=True)
class AuditPolicy:
    """Policy controlling allowed imports and builtins for sandboxed Python."""

    allowed_imports: FrozenSet[str] = DEFAULT_SAFE_IMPORTS
    allow_open_builtin: bool = False
    allow_getattr_builtin: bool = False
    max_ast_nodes: int = 5000


@dataclass(frozen=True)
class AuditViolation:
    """Single security violation discovered during AST walk."""

    rule_id: str
    severity: str
    line: int
    col: int
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "line": self.line,
            "col": self.col,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AuditReport:
    """Result of static Python AST security audit."""

    allowed: bool
    node_count: int
    imports_found: Tuple[str, ...]
    violations: Tuple[AuditViolation, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "node_count": self.node_count,
            "imports_found": list(self.imports_found),
            "violations": [v.to_dict() for v in self.violations],
        }


class _SandboxAstVisitor(ast.NodeVisitor):
    def __init__(self, policy: AuditPolicy) -> None:
        self.policy = policy
        self.violations: List[AuditViolation] = []
        self.imports_found: List[str] = []
        self.node_count = 0

    def generic_visit(self, node: ast.AST) -> None:
        self.node_count += 1
        super().generic_visit(node)

    def _add(self, rule_id: str, severity: str, node: ast.AST, detail: str) -> None:
        self.violations.append(
            AuditViolation(
                rule_id=rule_id,
                severity=severity,
                line=getattr(node, "lineno", 0),
                col=getattr(node, "col_offset", 0),
                detail=detail,
            )
        )

    def _check_module_name(self, mod_name: str, node: ast.AST) -> None:
        root = mod_name.split(".", 1)[0]
        self.imports_found.append(mod_name)
        if root in BLOCKED_MODULES:
            self._add("BLOCKED_UNSAFE_IMPORT", "critical", node, f"Unsafe module import '{mod_name}' is blocked.")
        elif root not in self.policy.allowed_imports:
            self._add("UNALLOWLISTED_IMPORT", "high", node, f"Module '{mod_name}' is not in allowed_imports.")

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_module_name(alias.name, node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level and node.level > 0:
            self._add("RELATIVE_IMPORT_BLOCKED", "high", node, "Relative imports are blocked in sandbox.")
        if any(alias.name == "*" for alias in node.names):
            self._add("WILDCARD_IMPORT_BLOCKED", "high", node, "Wildcard 'import *' is blocked.")
        if node.module:
            self._check_module_name(node.module, node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in BLOCKED_GADGET_ATTRS:
            self._add("GADGET_CHAIN_ATTRIBUTE", "critical", node, f"Access to escape attribute '{node.attr}' is blocked.")
        elif node.attr.startswith("__") and node.attr.endswith("__"):
            self._add("DUNDER_ATTRIBUTE_BLOCKED", "high", node, f"Dunder attribute '{node.attr}' access is blocked.")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in BLOCKED_GADGET_ATTRS:
            self._add("GADGET_NAME_BLOCKED", "critical", node, f"Reference to '{node.id}' is blocked.")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        # Catch string subscript lookups like obj["__globals__"]
        sl = node.slice
        val = sl.value if isinstance(sl, ast.Constant) and isinstance(sl.value, str) else None
        if val and val in BLOCKED_GADGET_ATTRS:
            self._add("GADGET_SUBSCRIPT_ACCESS", "critical", node, f"Subscript access to '{val}' is blocked.")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
            if name == "open" and self.policy.allow_open_builtin:
                pass
            elif name == "getattr" and self.policy.allow_getattr_builtin:
                pass
            elif name in BLOCKED_CALLS:
                self._add("UNSAFE_BUILTIN_CALL", "critical", node, f"Call to '{name}()' is blocked.")
        elif isinstance(func, ast.Attribute):
            if func.attr in {"import_module", "system", "popen", "run", "Popen", "exec_module"}:
                self._add("UNSAFE_METHOD_CALL", "critical", node, f"Call to '.{func.attr}()' is blocked.")
        self.generic_visit(node)


def audit_python_source(
    source: str,
    policy: Optional[AuditPolicy] = None,
) -> AuditReport:
    """Parse and statically audit LLM-generated Python code before sandbox execution."""
    cfg = policy or AuditPolicy()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        v = AuditViolation(
            rule_id="SYNTAX_ERROR",
            severity="high",
            line=exc.lineno or 0,
            col=exc.offset or 0,
            detail=f"Python syntax error: {exc.msg}",
        )
        return AuditReport(allowed=False, node_count=0, imports_found=(), violations=(v,))

    visitor = _SandboxAstVisitor(cfg)
    visitor.visit(tree)

    if visitor.node_count > cfg.max_ast_nodes:
        visitor.violations.append(
            AuditViolation(
                rule_id="AST_COMPLEXITY_LIMIT",
                severity="high",
                line=1,
                col=0,
                detail=f"AST node count {visitor.node_count} exceeds max {cfg.max_ast_nodes}.",
            )
        )

    return AuditReport(
        allowed=len(visitor.violations) == 0,
        node_count=visitor.node_count,
        imports_found=tuple(sorted(set(visitor.imports_found))),
        violations=tuple(visitor.violations),
    )
