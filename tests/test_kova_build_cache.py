import json
import os
import tempfile
import unittest
from pathlib import Path

from vld.kova_mod_builder import build_cached_kova_mod_harness
from vld.kovasmith.emitter import compile_and_run_kova_program
from vld.kovasmith.model import KSProgram


class TestKovaBuildCache(unittest.TestCase):
    def test_compiler_and_sdk_content_invalidate_both_native_caches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compiler = root / "bin" / "kova"
            compiler.parent.mkdir()
            compiler_src = (
                '#!/bin/sh\nwhile [ "$1" != "-o" ]; do shift; done\n'
                'printf "#!/bin/sh\\nprintf 1\\n" > "$2"\nexit 0\n'
            )
            compiler.write_text(compiler_src)
            compiler.chmod(0o755)
            sdk = root / "std"
            sdk.mkdir()
            sdk_input = sdk / "lib.kova"
            sdk_input.write_text("A")
            harness = root / "test.kova"
            harness.write_text("test")
            golden = Path(__file__).resolve().parents[1] / "suites/kovasmith/scalar_golden_cases.v1.json"
            program = KSProgram.from_dict(json.loads(golden.read_text())["cases"][0]["program"])

            def build_harness():
                return build_cached_kova_mod_harness(compiler, harness, mod_name="vld_cache_test")

            first = build_harness()
            self.assertEqual(build_harness(), first)
            self.assertEqual(compile_and_run_kova_program(compiler, program).outcome, "Pass")
            sdk_input.write_text("B")
            self.assertNotEqual(build_harness(), first)
            self.assertEqual(compile_and_run_kova_program(compiler, program).outcome, "Pass")

            stat = compiler.stat()
            compiler.write_text(compiler_src.replace("exit 0", "exit 1"))
            os.utime(compiler, ns=(stat.st_atime_ns, stat.st_mtime_ns))
            self.assertEqual(compiler.stat().st_size, stat.st_size)
            with self.assertRaisesRegex(RuntimeError, "kova build"):
                build_harness()
            self.assertEqual(compile_and_run_kova_program(compiler, program).outcome, "CompileReject")
