"""Run the pinned ehbom validator. No SBOM data leaves the runner."""

from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import quote
from urllib.request import urlopen
import zipfile


VERSION = "0.1.1"
RELEASE = "https://github.com/EmbedHarbor/ehbom/releases/download/v" + VERSION
PINS = Path(__file__).with_name("SHA256SUMS")
PROFILES = ("format", "cisa", "bsi", "cra")
DECISIONS = {
    0: ("COMPLETE", "ALLOW"),
    1: ("COMPLETE", "BLOCK"),
    3: ("UNSUPPORTED", "HOLD"),
    4: ("INCOMPLETE", "HOLD"),
}
STATUSES = {
    "VALID", "INVALID", "FORMAT_REJECTED", "UNSUPPORTED", "INCOMPLETE",
    "ENGINE_ERROR", "PARTIAL", "COMPLETE", "NOT_ASSESSED", "ERROR",
    "PASSED", "FAILED", "REVIEW_REQUIRED", "UNKNOWN",
}
COUNTS = {
    "PASSED", "FAILED", "REVIEW_REQUIRED", "NOT_APPLICABLE", "NOT_ASSESSED",
    "NOT_EVALUATED", "WARNING", "ERROR", "UNKNOWN",
}
MAX_SOURCE = 20_000_000


class Failure(Exception):
    """Only static operator messages may be shown in workflow logs."""


def boolean(value):
    if value not in ("true", "false"):
        raise Failure("Boolean inputs must be true or false.")
    return value == "true"


def profiles(value):
    if value == "all":
        return PROFILES
    requested = value.split(",")
    if not set(requested).issubset(PROFILES):
        raise Failure("Invalid profile. Use all, format, cisa, bsi, cra or a comma-separated selection.")
    return tuple(p for p in PROFILES if p == "format" or p in requested)


def read_source(root, name):
    # Disallow network, device, alternate-stream and escaping paths on all OSes.
    if not name or ":" in name or re.search(r"[\x00-\x1f\x7f]", name):
        raise Failure("Invalid SBOM path.")
    rel = Path(name.replace("\\", "/"))
    if not rel.parts or rel.anchor or ".." in rel.parts:
        raise Failure("Provide a file relative to the workspace.")
    root = root.resolve(strict=True)
    path = root
    for part in rel.parts:
        if part.casefold() == ".git":
            raise Failure("Git metadata is outside the supported input scope.")
        path = path / part
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise Failure("Symlinks and reparse points are not supported.")
    path.resolve(strict=True).relative_to(root)
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SOURCE:
        raise Failure("Expected a regular file up to 20,000,000 bytes.")
    with path.open("rb") as source:
        data = source.read(MAX_SOURCE + 1)
    if not data or len(data) > MAX_SOURCE:
        raise Failure("The SBOM is empty or too large.")
    return rel.as_posix(), data


def archive_name():
    system = platform.system().lower()
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64",
            "aarch64": "arm64"}.get(platform.machine().lower())
    if system not in ("linux", "darwin", "windows") or not arch:
        raise Failure("Unsupported runner. Use Linux, macOS or Windows on x64 or ARM64.")
    extension = "zip" if system == "windows" else "tar.gz"
    return f"ehbom-{VERSION}-{system}-{arch}.{extension}"


def install(directory):
    name = archive_name()
    pins = {f: digest for digest, f in (line.split() for line in PINS.read_text().splitlines())}
    # The immutable pins ship with this action. Never take a digest from the same download.
    with urlopen(f"{RELEASE}/{name}", timeout=60) as response:
        data = response.read(8_000_000)
    if hashlib.sha256(data).hexdigest() != pins[name]:
        raise Failure("The downloaded CLI does not match the pinned release checksum.")
    # Extract exactly one member and ignore permissions and paths in the archive.
    if name.endswith(".zip"):
        path = directory / "ehbom.exe"
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            path.write_bytes(archive.read("ehbom/ehbom.exe"))
    else:
        path = directory / "ehbom"
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            path.write_bytes(archive.extractfile("ehbom/ehbom").read())
    path.chmod(0o700)
    return path


def checked_summary(raw, code, selected):
    if code not in DECISIONS:
        raise Failure("CLI execution failed. Check the SBOM and runner configuration.")
    summary = json.loads(raw)
    execution, gate = DECISIONS[code]
    required = {
        "kind": "summary", "version": VERSION, "command": "validate", "contractVersion": 1,
        "exitCode": code, "execution": execution, "gate": gate, "profiles": list(selected),
        "strictEmbeddedSignature": False,
    }
    statuses, checks = summary["statuses"], summary["checks"]
    if (any(summary.get(k) != v for k, v in required.items())
            or set(statuses) != set(selected) or not set(statuses.values()) <= STATUSES
            or not checks or not set(checks) <= COUNTS
            or any(type(n) is not int or n < 0 for n in checks.values())):
        raise Failure("CLI returned an inconsistent assessment.")
    # Copy only validated contract fields. Never export the raw evidence report.
    return dict(required, statuses=statuses, checks=checks)


def sarif(summary, details, relative_path):
    if any(details[k] != summary[k] for k in ("execution", "gate", "exitCode", "contractVersion")):
        raise Failure("Detailed assessment disagrees with the CLI summary.")
    results = []
    rules = {}
    findings = Counter()
    uri = quote(relative_path, safe="/")
    for profile in summary["profiles"]:
        section = details["assessment"][profile]
        if profile == "format":
            rows = section["checks"].items()
        else:
            key = "code" if profile == "bsi" else "id"
            items = "requirements" if profile == "cisa" else "rules"
            rows = ((r[key], r["status"]) for r in section.get(items, []))
        for identifier, status in rows:
            if status not in ("FAILED", "REVIEW_REQUIRED", "WARNING"):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", identifier):
                raise Failure("Unexpected rule identifier.")
            rule = profile + "/" + identifier
            message = f"SBOM check {rule} returned {status}. Review this rule with ehbom validate."
            rules[rule] = {"id": rule, "shortDescription": {"text": f"SBOM check {rule}"}}
            findings[status] += 1
            results.append({
                "ruleId": rule, "level": "error" if status == "FAILED" else "warning",
                "message": {"text": message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            })
    for status in ("FAILED", "REVIEW_REQUIRED", "WARNING"):
        if findings[status] != summary["checks"].get(status, 0):
            raise Failure("SARIF findings disagree with the CLI summary.")
    driver = {"name": "ehbom", "semanticVersion": VERSION, "rules": list(rules.values())}
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def publish(summary, report, sarif_path):
    gate, code = summary["gate"], summary["exitCode"]
    lines = [
        f"## ehbom {VERSION} — {gate}", "",
        "| Profile | Status |", "| --- | --- |",
        *(f"| {p} | {summary['statuses'][p]} |" for p in summary["profiles"]),
        "", " · ".join(f"{k}: {v}" for k, v in sorted(summary["checks"].items())), "",
        "This decision covers only the selected checks. Review warnings and unassessed items.", "",
    ]
    outputs = {"gate": gate, "exit-code": code, "report-path": report, "sarif-path": sarif_path or ""}
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
        stream.write("\n".join(lines))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        for key, value in outputs.items():
            if "\n" in str(value) or "\r" in str(value):
                raise Failure("Invalid runner output path.")
            stream.write(f"{key}={value}\n")
    print(f"ehbom {VERSION} | {gate} | CLI exit {code}")


def run():
    selected = profiles(os.environ["EHBOM_PROFILE"])
    enforce = boolean(os.environ["EHBOM_FAIL_ON_BLOCK"])
    generate_sarif = boolean(os.environ["EHBOM_SARIF"])
    root = Path(os.environ["GITHUB_WORKSPACE"])
    relative, data = read_source(root, os.environ["EHBOM_SBOM"])
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="ehbom-cli-", dir=temp) as tmp:
        directory = Path(tmp)
        binary = install(directory)
        command = [str(binary), "validate", "-", "--profile", ",".join(selected), "--json"]
        if generate_sarif:
            command += ["--details", str(directory / "evidence.json")]
        # Keep the validator out of the checkout and pass no repository credentials.
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP") if k in os.environ}
        result = subprocess.run(command, cwd=directory, env=env, input=data,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
        code = result.returncode
        summary = checked_summary(result.stdout, code, selected)
        sarif_data = None
        if generate_sarif and code in (0, 1):
            evidence = json.loads((directory / "evidence.json").read_bytes())
            sarif_data = sarif(summary, evidence, relative)

    reports = Path(tempfile.mkdtemp(prefix="ehbom-reports-", dir=temp))
    report = reports / "summary.json"
    write_json(report, summary)
    location = reports / "results.sarif" if sarif_data else None
    if location:
        write_json(location, sarif_data)
    publish(summary, report, location)
    return 0 if code == 1 and not enforce else code


def main():
    try:
        return run()
    except Failure as exc:
        print(f"::error::{exc}")
    except Exception:
        # Exceptions can include file names or attacker-controlled document text.
        print("::error::Unable to validate. Check the input file, release access and runner configuration.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
