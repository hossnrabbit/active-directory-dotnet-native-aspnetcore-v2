"""Compare NuGet advisories for the production projects with the exact trusted base.

NuGet's own restore audit supplies the findings. A restore that did not audit,
or could not reach the advisory data, is missing evidence and blocks.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from dependencies import Blocked, ERRORS, PROJECTS, literal_pin, patched, require, version


SEVERITY = {"NU1901": 1, "NU1902": 2, "NU1903": 3, "NU1904": 4}
NO_EVIDENCE = {"NU1900", "NU1905"}
ADVISORY = re.compile(r"https://github\.com/advisories/GHSA(?:-[0-9a-z]{4}){3}", re.I)
DOWNGRADE = re.compile(r"Detected package downgrade: (\S+) from (\S+) to (\S+?)\.?(?:\s|$)")


class RestoreFailed(Blocked):
    pass


def restore(root, path):
    project = Path(root) / path
    assets = project.parent / "obj" / "project.assets.json"
    assets.unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
    result = subprocess.run(
        ["dotnet", "restore", str(project), "--force", "--nologo", "-p:NuGetAudit=true",
         "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low", "-p:EnableWindowsTargeting=true"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=420,
        env={**env, "DOTNET_CLI_TELEMETRY_OPTOUT": "1"})
    if result.returncode:
        print(result.stdout.decode("utf-8", "replace")[-3000:])
    require(assets.is_file(), f"restore produced no evidence (exit {result.returncode}): {path}")
    return json.loads(assets.read_text(encoding="utf-8")), result.returncode


def findings(assets):
    audit = assets["project"]["restore"].get("restoreAuditProperties") or {}
    require(audit.get("enableAudit") == "true" and audit.get("auditMode") == "all"
            and audit.get("auditLevel") == "low" and not audit.get("suppressedAdvisories"),
            "NuGet audit was disabled or narrowed")
    result = {}
    for log in assets.get("logs", []):
        require(log["code"] not in NO_EVIDENCE, "NuGet advisory data was unavailable")
        if log["code"] in SEVERITY:
            url = ADVISORY.search(log["message"])
            require(url and log.get("libraryId"), "unrecognized NuGet advisory")
            key = (log["libraryId"].lower(), url[0].lower())
            result[key] = max(SEVERITY[log["code"]], result.get(key, 0))
    return result


def required_updates(assets, path, data):
    """Direct pins that NuGet itself reports as too low for the proposed identity packages."""
    needed = {}
    for log in assets.get("logs", []):
        if log["code"] == "NU1605":
            match = DOWNGRADE.search(log["message"])
            require(match, "unrecognized NuGet downgrade")
            package, minimum, _ = match.groups()
            if package not in needed or version(minimum) > version(needed[package]):
                needed[package] = minimum
    return [{"path": path, "package": p, "old": literal_pin(data, p), "new": v} for p, v in sorted(needed.items())]


def audit(root, paths=PROJECTS):
    result = {}
    for path in paths:
        assets, code = restore(root, path)
        if code:
            codes = sorted({log["code"] for log in assets.get("logs", []) if log.get("level") == "Error"})
            raise RestoreFailed(f"restore failed for {path}: {', '.join(codes) or code}")
        result[path] = findings(assets)
    return result


def compare(base, candidate):
    require(set(base) == set(candidate) and base, "audits cover different projects")
    regressions = []
    for path in sorted(candidate):
        for key, severity in sorted(candidate[path].items()):
            if severity > base[path].get(key, 0):
                regressions.append({"path": path, "package": key[0], "advisory": key[1],
                                    "severity": severity, "baseline": base[path].get(key)})
    return {"baseline": sum(map(len, base.values())), "candidate": sum(map(len, candidate.values())),
            "regressions": regressions}


def patched_additions(root, regressions):
    """Direct references that lift vulnerable transitive packages to their first patched version."""
    grouped = {}
    for r in regressions:
        grouped.setdefault((r["path"], r["package"]), []).append(r["advisory"])
    additions = []
    for (path, package), advisories in sorted(grouped.items()):
        assets = json.loads((Path(root) / path).parent.joinpath("obj", "project.assets.json").read_text(encoding="utf-8"))
        found = [name.split("/") for name in assets["libraries"] if name.lower().startswith(package + "/")]
        require(len(found) == 1, f"ambiguous resolved version: {package}")
        name, resolved = found[0]
        additions.append({"path": path, "package": name, "resolved": resolved,
                          "new": patched(name, resolved, advisories), "advisories": sorted(advisories)})
    return additions


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument("--candidate-root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = compare(audit(args.base_root), audit(args.candidate_root))
    except ERRORS as exc:
        print(f"blocked: {exc}", file=sys.stderr)
        return 1
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Advisories: {result['baseline']} on base, {result['candidate']} on candidate, "
          f"{len(result['regressions'])} new or worse")
    return int(bool(result["regressions"]))


if __name__ == "__main__":
    sys.exit(main())
