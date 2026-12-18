"""Unit tests for python-ast-sandbox-import-auditor."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from python_ast_sandbox_import_auditor import AuditPolicy, audit_python_source
from python_ast_sandbox_import_auditor.cli import main as cli_main


class TestPythonAstSandboxImportAuditor(unittest.TestCase):
    def test_allows_safe_stdlib_calculation(self) -> None:
        src = "import math\nimport json\ndata = [math.factorial(i) for i in range(5)]\nresult = json.dumps(data)"
        rep = audit_python_source(src)
        self.assertTrue(rep.allowed)
        self.assertEqual(rep.imports_found, ("json", "math"))

    def test_blocks_unsafe_imports_ctypes_and_subprocess(self) -> None:
        src = "import ctypes\nfrom subprocess import Popen\n"
        rep = audit_python_source(src)
        self.assertFalse(rep.allowed)
        rules = {v.rule_id for v in rep.violations}
        self.assertIn("BLOCKED_UNSAFE_IMPORT", rules)

    def test_blocks_dynamic_import_eval_and_exec(self) -> None:
        src = "mod = __import__('os')\neval('1+1')\nexec('x=2')"
        rep = audit_python_source(src)
        self.assertFalse(rep.allowed)
        call_violations = [v for v in rep.violations if v.rule_id == "UNSAFE_BUILTIN_CALL"]
        self.assertEqual(len(call_violations), 3)

    def test_blocks_subclasses_globals_and_subscript_gadget_chains(self) -> None:
        src = "x = ().__class__.__base__.__subclasses__()\ny = fn.__globals__['__builtins__']"
        rep = audit_python_source(src)
        self.assertFalse(rep.allowed)
        rules = {v.rule_id for v in rep.violations}
        self.assertIn("GADGET_CHAIN_ATTRIBUTE", rules)
        self.assertIn("GADGET_SUBSCRIPT_ACCESS", rules)

    def test_blocks_syntax_error_and_ast_size_limit(self) -> None:
        bad_syn = "def broken(:"
        self.assertEqual(audit_python_source(bad_syn).violations[0].rule_id, "SYNTAX_ERROR")

        big = "\n".join(f"x_{i} = {i}" for i in range(50))
        rep = audit_python_source(big, AuditPolicy(max_ast_nodes=20))
        self.assertFalse(rep.allowed)
        self.assertIn("AST_COMPLEXITY_LIMIT", {v.rule_id for v in rep.violations})

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["demo"])
        self.assertTrue(parsed["results"]["safe_math"]["allowed"])
        self.assertFalse(parsed["results"]["gadget_escape"]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "safe.py"
            p.write_text("import statistics\nmean = statistics.mean([1, 2, 3])\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["allowed"])
