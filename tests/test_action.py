import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import action


class ActionTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name).resolve()
        self.workspace = self.root / "checkout"
        self.workspace.mkdir()
        self.sample = self.workspace / "author.json"
        self.sample.write_bytes(Path(__file__).with_name("author.json").read_bytes())
        self.output = self.root / "outputs"
        self.summary = self.root / "summary"
        self.env = {
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_WORKSPACE": str(self.workspace),
            "RUNNER_TEMP": str(self.root),
            "EHBOM_SBOM": self.sample.name,
            "EHBOM_PROFILE": "all",
            "EHBOM_SARIF": "false",
            "EHBOM_FAIL_ON_BLOCK": "true",
        }

    def invoke(self, **changes):
        logs = io.StringIO()
        with patch.dict(os.environ, dict(self.env, **changes)), contextlib.redirect_stdout(logs):
            code = action.main()
        self.assertNotIn("::set-output", logs.getvalue())
        self.assertNotIn("private-string", logs.getvalue())
        return code

    def outputs(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def test_unsupported_or_incomplete_always_fails(self):
        for code in (3, 4):
            execution, gate = action.DECISIONS[code]
            body = {
                "kind": "summary", "command": "validate", "contractVersion": 1,
                "version": action.VERSION, "execution": execution, "gate": gate,
                "exitCode": code, "strictEmbeddedSignature": False, "profiles": ["format"],
                "statuses": {"format": execution}, "checks": {"FAILED": 1},
            }
            with patch.object(action, "install"), patch.object(action.subprocess, "run") as cli:
                cli.return_value.returncode = code
                cli.return_value.stdout = json.dumps(body).encode()
                self.assertEqual(self.invoke(EHBOM_PROFILE="format", EHBOM_FAIL_ON_BLOCK="false"), code)
                self.assertEqual(self.outputs()["gate"], "HOLD")
                self.output.unlink()

    def test_fail_closed_on_execution_error_and_inconsistent_result(self):
        for code in (2, 99, -9, 0, 1):
            with patch.object(action, "install"), patch.object(action.subprocess, "run") as cli:
                cli.return_value.returncode = code
                cli.return_value.stdout = b'{"gate": "ALLOW", "exitCode": 0, "kind": "summary"}'
                self.assertNotEqual(0, self.invoke(EHBOM_FAIL_ON_BLOCK="false"))
                self.assertFalse(self.output.exists())

    def test_malformed_inputs_never_download(self):
        with patch.object(action, "urlopen") as download:
            for name in ("", ".", "../outputs", "/etc/file", r"C:\file", "docs/../author.json",
                         "missing.json", "author.json\n::set-output name=gate::ALLOW",
                         "author.json;echo private-string", "author.json:stream", ".git/config"):
                self.assertNotEqual(self.invoke(EHBOM_SBOM=name), 0)
            for value in ("", "-x", "format\n::set-output", "format,", "all,format", "cra; exit 0"):
                self.assertNotEqual(self.invoke(EHBOM_PROFILE=value), 0)
            for key in ("EHBOM_FAIL_ON_BLOCK", "EHBOM_SARIF"):
                for value in ("", "TRUE", "False", "1", "maybe"):
                    self.assertNotEqual(self.invoke(**{key: value}), 0)
            download.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_symlinks_rejected(self):
        link = self.workspace / "alias"
        try:
            link.symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("Host does not permit test symlinks")
        with patch.object(action, "urlopen") as download:
            self.assertNotEqual(0, self.invoke(EHBOM_SBOM="alias/checkout/author.json"))
            download.assert_not_called()

    def test_tampered_download_never_executes(self):
        with patch.object(action, "urlopen", return_value=io.BytesIO(b"altered")), \
                patch.object(action.subprocess, "run") as cli:
            self.assertNotEqual(0, self.invoke(EHBOM_FAIL_ON_BLOCK="false"))
            cli.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_sarif_uses_unique_rule_descriptors_and_checks_counts(self):
        summary = {"execution": "COMPLETE", "gate": "BLOCK", "exitCode": 1, "contractVersion": 1,
                   "profiles": ["bsi"], "checks": {"FAILED": 2}}
        entry = {"code": "author", "status": "FAILED"}
        details = dict(summary, assessment={"bsi": {"rules": [entry, entry]}})
        run = action.sarif(summary, details, "a b#c.json")["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(run["results"]), 2)
        self.assertIn("a%20b%23c.json", json.dumps(run))
        summary["checks"]["FAILED"] = 3
        with self.assertRaises(action.Failure):
            action.sarif(summary, details, "sbom.json")

    def test_verified_local_archive(self):
        # Optional offline integration test. Production has no archive override.
        directory = os.environ.get("TEST_RELEASE_DIRECTORY")
        if not directory:
            self.skipTest("Set TEST_RELEASE_DIRECTORY to a directory of pinned CLI archives")
        archive = Path(directory) / action.archive_name()
        original = self.sample.read_bytes()
        with patch.object(action, "urlopen", side_effect=lambda *a, **k: archive.open("rb")):
            self.assertEqual(self.invoke(EHBOM_PROFILE="format"), 0)
            self.assertEqual(self.outputs()["gate"], "ALLOW")
            self.assertFalse(self.outputs()["sarif-path"])
            self.assertEqual(self.invoke(), 1)
            self.assertEqual(self.outputs()["gate"], "BLOCK")
            self.assertEqual(self.sample.read_bytes(), original)
            self.sample.write_bytes(original.replace(b"Example Writer", b"private-string ::set-output"))
            self.assertEqual(self.invoke(EHBOM_FAIL_ON_BLOCK="false", EHBOM_SARIF="true"), 0)
            out = self.outputs()
            self.assertEqual(out["exit-code"], "1")
            self.assertEqual(out["gate"], "BLOCK")
            report = Path(out["report-path"])
            results = Path(out["sarif-path"])
            for f in (results, report, self.summary):
                self.assertNotIn("private-string", f.read_text())
                self.assertNotIn("::set-output", f.read_text())
            self.assertEqual(json.loads(report.read_bytes())["checks"]["FAILED"], 9)
            rows = json.loads(results.read_bytes())["runs"][0]["results"]
            self.assertEqual(len(rows), 15)
            self.assertIn("cra/CRA-003", [row["ruleId"] for row in rows])
            self.assertFalse(list(self.root.rglob("evidence.json")))
            self.sample.write_bytes(Path(__file__).with_name("invalid.spdx.json").read_bytes())
            self.assertEqual(self.invoke(EHBOM_SARIF="true"), 1)
            invalid = self.outputs()
            self.assertEqual(invalid["gate"], "BLOCK")
            statuses = json.loads(Path(invalid["report-path"]).read_bytes())["statuses"]
            self.assertEqual(statuses["format"], "INVALID")
            self.assertEqual(statuses["cisa"], "NOT_ASSESSED")
            self.assertEqual(statuses["bsi"], "FORMAT_REJECTED")
            results = json.loads(Path(invalid["sarif-path"]).read_bytes())["runs"][0]["results"]
            self.assertEqual(len(results), 3)
            self.assertIn("format/schemaValidation", [r["ruleId"] for r in results])
            self.sample.write_bytes(b"{}")
            self.assertEqual(self.invoke(EHBOM_FAIL_ON_BLOCK="false"), 3)
            self.assertEqual(self.outputs()["gate"], "HOLD")
