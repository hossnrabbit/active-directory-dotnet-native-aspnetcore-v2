"""Build and test the candidate beside its exact base, and collect evidence for the agents.

Runs on Windows without AI or publication credentials, because it executes candidate code.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from dependencies import ERRORS, PROJECTS, require


API_LIMIT = 40_000_000


def suite(root):
    """Run a tree's own sample checks and return its two scenario reports."""
    with tempfile.TemporaryDirectory(prefix="sample-results-") as folder:
        result = subprocess.run(["pwsh", "-NoProfile", "-File", str(root / "tests" / "sample" / "run.ps1"),
                                 "-Results", folder], cwd=root, timeout=25 * 60)
        reports = [json.loads(f.read_text(encoding="utf-8-sig")) for f in sorted(Path(folder).glob("*.json"))]
    require({r["scenario"] for r in reports} == {"ProtectedApi", "GraphApi"}, "incomplete sample results")
    passed = all(r["build"] == r["functional"] == "PASS" for r in reports)
    require(passed == (result.returncode == 0), "sample exit code disagrees with its reports")
    return reports


def without_position(line):
    return re.sub(r"\(\d+(?:,\d+)*\)", "", line)


def compare(base, candidate):
    require(all(r["build"] == r["functional"] == "PASS" for r in base),
            "the trusted base fails its own checks; this is not an upgrade regression")
    known = {without_position(line) for r in base for line in r["diagnostics"]}
    failures = []
    for r in candidate:
        if r["build"] == r["functional"] == "PASS":
            continue
        failures.append({"scenario": r["scenario"], "stage": "tests" if r["build"] == "PASS" else "build",
                         "errors": [l for l in r["diagnostics"] if re.search(r"\berror\b", l)][:60],
                         "tests": [t for t in r["tests"] if t["outcome"] != "Passed"]})
    new = sorted({l for r in candidate for l in r["diagnostics"] if without_position(l) not in known})
    return {"failures": failures, "newDiagnostics": new[:150]}


def resolved(root):
    """Identity packages restored for the samples, mapped to version and XML documentation files."""
    packages = {}
    for path in PROJECTS:
        assets = json.loads((root / path).parent.joinpath("obj", "project.assets.json").read_text(encoding="utf-8"))
        folders = [Path(f) for f in assets["packageFolders"]]
        for target in assets["targets"].values():
            for library, item in target.items():
                name, version = library.split("/")
                if item.get("type") != "package" or not name.startswith(("Microsoft.Identity.", "Microsoft.Graph")):
                    continue
                files = packages.setdefault((name, version), {})
                for dll in item.get("compile", {}):
                    docs = Path(assets["libraries"][library]["path"], dll).with_suffix(".xml")
                    for folder in folders:
                        if (folder / docs).is_file():
                            files[f"{name}.{version}.{docs.parent.name}.xml"] = folder / docs
    return packages


def members(files):
    return {m.get("name") for file in files.values() for m in ET.parse(file).iter("member")}


def api_evidence(base_root, candidate_root, output):
    before, after = resolved(base_root), resolved(candidate_root)
    old = {}
    for (name, version), files in before.items():
        old.setdefault(name, {})[version] = files
    (output / "api").mkdir(parents=True)
    changes, size = [], 0
    for (name, version), files in sorted(after.items()):
        if (name, version) in before:
            continue
        previous = old.get(name, {})
        removed = set().union(*map(members, previous.values())) if previous else set()
        added = members(files)
        changes.append({"package": name, "from": sorted(previous), "to": version, "documented": bool(files),
                        "removed": sorted(removed - added), "added": sorted(added - removed)})
        for label, file in files.items():
            data = file.read_bytes()
            size += len(data)
            require(size <= API_LIMIT, "SDK API evidence exceeds size limit")
            (output / "api" / label).write_bytes(data)
    require(size, "no SDK API evidence for the updated packages")
    return changes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        root, output = Path.cwd(), args.output
        output.mkdir(parents=True)
        report = compare(suite(args.base_root), suite(root))
        # A failed compile still restores, so SDK evidence is available for build breaks.
        changes = api_evidence(args.base_root, root, output)
        (output / "diagnostics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (output / "api-changes.json").write_text(json.dumps(changes, indent=2), encoding="utf-8")
    except ERRORS as exc:
        print(f"::error::blocked: {exc}")
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
