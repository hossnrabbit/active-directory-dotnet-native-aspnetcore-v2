import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

import agents
import audit
import dependencies as d
import diagnose


ROOT = Path(__file__).resolve().parents[1]
REAL_OPTIONS = d.release_options
CONTENTS = {p: (ROOT / p).read_bytes() for p in d.PROJECTS}
BASE = "b" * 40
REPO = "example/sample"


def release(package, version="99.0.0"):
    return {"version": version, "frameworks": ["netstandard2.0"], "commit": "a" * 40,
            "tag": "a" * 40, "unreleased": [],
            "release": f"https://github.com/{d.PACKAGES[package]}/releases/tag/{version}",
            "sha256": "a" * 64, "url": "https://api.nuget.org/example"}


def options(contents=CONTENTS, excluded=None, listed=("99.0.0", "98.0.0", "97.0.0"), evidence=release):
    return REAL_OPTIONS(contents, excluded, lambda p: list(listed), evidence)


def proposal(contents=CONTENTS, version="99.0.0"):
    return [{"path": p, "package": k, "new": version} for p, pins in d.identity_pins(contents).items() for k in pins]


def plan(base=BASE, contents=CONTENTS):
    evidence, changes = d.select(contents, options(contents), proposal(contents))
    return {"schema": 2, "repo": REPO, "branch": "master", "base": base, "status": "update", "overlap": [],
            "rationale": "", "evidence": evidence, "changes": changes, "required": [], "additions": [], "excluded": {}}


def pinned(version):
    return {path: d.set_pins(data, [{"package": p, "old": v, "new": version} for p, v in d.inventory(data, path).items()])
            for path, data in CONTENTS.items()}


class FakeAgent:
    """Stands in for Copilot; answers pass through the same validators."""
    def __init__(self, *answers):
        self.answers, self.files = list(answers), {}

    def put(self, path, value):
        self.files[path] = value

    def ask(self, role, task, validate):
        answer = self.answers.pop(0)
        return answer, validate(answer)


class Discovery(unittest.TestCase):
    def test_inventory_accepts_real_sdk_and_classic_projects(self):
        packages = {p: d.inventory(data, p) for p, data in CONTENTS.items()}
        classic = next(p for p in packages if p.startswith("2.") and "TodoListClient" in p)
        self.assertIn(d.CLIENT + ".Extensions.Msal", packages[classic])
        self.assertNotIn("Newtonsoft.Json", packages[classic])
        self.assertEqual(set(d.PACKAGES), set.union(*(set(v) for v in packages.values())))

    def test_latest_listed_stable_across_registration_pages(self):
        prefix = f"{d.REG}/{d.CLIENT.lower()}/"
        def leaf(v, listed=True):
            return {"catalogEntry": {"id": d.CLIENT, "version": v, "listed": listed}}
        pages = {prefix + "index.json": {"count": 2, "items": [
            {"count": 2, "items": [leaf("1.2.0"), leaf("1.11.0")]},
            {"@id": prefix + "page/2.json"}]},
            prefix + "page/2.json": {"count": 2, "items": [leaf("2.0.0", False), leaf("3.0.0-rc.1")]}}
        self.assertEqual(["1.11.0", "1.2.0"], d.stable_versions(d.CLIENT, pages.__getitem__))
        pages[prefix + "page/2.json"]["count"] += 1
        with self.assertRaisesRegex(d.Blocked, "incomplete"):
            d.stable_versions(d.CLIENT, pages.__getitem__)

    def test_package_commit_must_be_in_the_published_tag_history(self):
        commit = "a" * 40
        nuspec = (f'<package><metadata><id>{d.CLIENT}</id><version>1.0.0</version>'
                  f'<repository type="git" url="https://github.com/{d.MSAL}.git" '
                  f'commit="{commit}"/></metadata></package>')
        package = io.BytesIO()
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr(d.CLIENT + ".nuspec", nuspec)
            archive.writestr("lib/net462/msal.dll", b"dll")
            archive.writestr("lib/net9.0/_._", b"")
        stable = {"tag_name": "1.0.0", "draft": False, "prerelease": False, "published_at": "2025"}
        tag = {"object": {"type": "commit", "sha": BASE}}
        ahead = {"status": "ahead", "behind_by": 0, "ahead_by": 1, "merge_base_commit": {"sha": commit},
                 "commits": [{"sha": BASE}]}
        with patch.object(d, "fetch", return_value=package.getvalue()), \
             patch.object(d, "github", side_effect=[
                 stable, {"object": {"type": "tag", "sha": BASE}}, {"object": {"type": "commit", "sha": commit}},
                 stable, tag, ahead,
                 stable, tag, dict(ahead, status="diverged", behind_by=1)]):
            exact = d.published(d.CLIENT, "1.0.0")
            self.assertEqual((["net462"], []), (exact["frameworks"], exact["unreleased"]))
            self.assertEqual([BASE], d.published(d.CLIENT, "1.0.0")["unreleased"])
            with self.assertRaisesRegex(d.Blocked, "not in the release tag history"):
                d.published(d.CLIENT, "1.0.0")

    def test_options_are_newest_verified_family_releases(self):
        def evidence(package, version):
            d.require((package, version) != (d.WEB, "99.0.0"), "tag missing")
            return release(package, version)
        found = options(evidence=evidence)
        self.assertEqual(["99.0.0", "98.0.0"], [r["version"] for r in found[d.MSAL]["releases"]])
        self.assertEqual(["98.0.0", "97.0.0"], [r["version"] for r in found[d.IDWEB]["releases"]])
        fallback = options(excluded={d.MSAL: ["99.0.0"]})
        self.assertEqual("98.0.0", fallback[d.MSAL]["releases"][0]["version"])
        self.assertEqual({}, options(pinned("99.0.0")))

    def test_missing_evidence_and_runtime_drop_block(self):
        with self.assertRaises(OSError):
            options(evidence=lambda *_: (_ for _ in ()).throw(OSError("offline")))
        with self.assertRaisesRegex(d.Blocked, "no supported asset"):
            options(evidence=lambda p, v: dict(release(p, v), frameworks=["net10.0"]))

    def test_proposal_must_be_complete_consistent_and_verified(self):
        good = proposal()
        d.select(CONTENTS, options(), list(reversed(good)))
        unused = {"path": next(p for p in CONTENTS if "TodoListService" in p), "package": d.CLIENT, "new": "99.0.0"}
        mixed = copy.deepcopy(good)
        mixed[0]["new"] = "98.0.0"
        for bad in (good[1:], good + [unused], mixed, proposal(version="96.0.0"), []):
            with self.assertRaises(d.Blocked):
                d.select(CONTENTS, options(), bad)

    def test_overlap_uses_file_paths_even_for_renames(self):
        p = next(iter(CONTENTS))
        pull = {"number": 7, "head": {"sha": BASE}}
        with patch.object(d, "github", side_effect=[[pull], dict(pull, changed_files=1),
                                                   [{"filename": "other", "previous_filename": p}]]):
            self.assertEqual([7], d.overlaps(REPO, "master", {p}))
        with patch.object(d, "github", side_effect=[[pull], dict(pull, changed_files=2), []]):
            with self.assertRaisesRegex(d.Blocked, "incomplete PR"):
                d.overlaps(REPO, "master", {p})


class Planning(unittest.TestCase):
    def make(self, agent=None, contents=CONTENTS, overlap=(), probes=()):
        with patch.object(d, "remote_base", return_value=("master", BASE)), \
             patch.object(d, "baseline", return_value=contents), \
             patch.object(d, "git", return_value=b""), \
             patch.object(d, "overlaps", return_value=list(overlap)), \
             patch.object(d, "release_options", side_effect=lambda c, x=None: options(c, x)), \
             patch.object(agents, "release_notes", return_value={}), \
             patch.object(agents.audit, "audit", return_value={}), \
             patch.object(agents, "probe", side_effect=list(probes)), \
             contextlib.redirect_stdout(io.StringIO()):
            return agents.make_plan(BASE, REPO, lambda: agent or self.fail("no AI request is needed"))[0]

    def test_current_and_overlap_skip_without_ai(self):
        self.assertEqual(("skip", "current"), tuple(self.make(contents=pinned("99.0.0"))[k] for k in ("status", "reason")))
        duplicate = self.make(overlap=[30])
        self.assertEqual(("skip", "overlap", [30]), tuple(duplicate[k] for k in ("status", "reason", "overlap")))

    def test_rejected_release_falls_back_once_to_an_earlier_one(self):
        path = next(iter(d.PROJECTS))
        bad = ([], [], {"regressions": [{"path": p} for p in d.PROJECTS]})
        good = ([], [], {"regressions": [], "baseline": 1, "candidate": 0})
        answers = [{"reason": "r", "updates": proposal()}, {"reason": "r", "updates": proposal(version="98.0.0")}]
        fallback = self.make(FakeAgent(*answers), probes=[bad, good])
        self.assertEqual({"98.0.0"}, {c["new"] for c in fallback["changes"]})
        self.assertEqual({d.MSAL: ["99.0.0"], d.IDWEB: ["99.0.0"]}, fallback["excluded"])
        with self.assertRaisesRegex(d.Blocked, "also fails"):
            self.make(FakeAgent(*answers), probes=[audit.RestoreFailed("NU1107"), bad])

    def test_stale_base_blocks(self):
        with patch.object(d, "remote_base", return_value=("master", "a" * 40)):
            with self.assertRaisesRegex(d.Blocked, "remote default branch"):
                agents.make_plan(BASE, REPO, self.fail)


class Evidence(unittest.TestCase):
    def assets(self, *logs, mode="all"):
        return {"project": {"restore": {"restoreAuditProperties":
                {"enableAudit": "true", "auditLevel": "low", "auditMode": mode}}}, "logs": list(logs)}

    def advisory(self, code, suffix="aaaa"):
        return {"code": code, "libraryId": "Lib", "message": f"see https://github.com/advisories/GHSA-{suffix}-bbbb-cccc"}

    def test_only_new_or_worse_advisories_are_regressions(self):
        path = next(iter(d.PROJECTS))
        def report(*logs):
            return {path: audit.findings(self.assets(*logs))}
        base = report(self.advisory("NU1902"))
        self.assertEqual([], audit.compare(base, report(self.advisory("NU1901")))["regressions"])
        self.assertEqual(1, len(audit.compare(base, report(self.advisory("NU1903")))["regressions"]))
        self.assertEqual(1, len(audit.compare(base, report(self.advisory("NU1902"), self.advisory("NU1901", "dddd")))["regressions"]))

    def test_missing_audit_evidence_blocks(self):
        for assets in (self.assets({"code": "NU1900", "message": ""}), self.assets(mode="direct"),
                       {"project": {"restore": {}}}):
            with self.assertRaises(d.Blocked):
                audit.findings(assets)

    def test_required_dependency_comes_from_nuget_downgrade_error(self):
        path = next(iter(d.PROJECTS))
        old = d.literal_pin(CONTENTS[path], "Newtonsoft.Json")
        log = {"code": "NU1605", "message": "Warning As Error: Detected package downgrade: Newtonsoft.Json "
               f"from 99.1.0 to {old}. Reference the package directly from the project."}
        self.assertEqual([{"path": path, "package": "Newtonsoft.Json", "old": old, "new": "99.1.0"}],
                         audit.required_updates(self.assets(log), path, CONTENTS[path]))

    def test_patched_version_comes_from_the_matching_advisory_range(self):
        def fix(vulnerable, first):
            return {"package": {"ecosystem": "nuget", "name": "Lib"}, "vulnerable_version_range": vulnerable,
                    "first_patched_version": first}
        advisory = {"vulnerabilities": [fix(">= 8.0.0, <= 8.0.4", "8.0.5"), fix(">= 6.0.0, < 6.0.10", "6.0.10")]}
        url = ["https://github.com/advisories/ghsa-aaaa-bbbb-cccc"]
        with patch.object(d, "github", return_value=advisory), \
             patch.object(d, "stable_versions", return_value=["8.0.5", "6.0.10"]):
            self.assertEqual("6.0.10", d.patched("Lib", "6.0.5", url))
            with self.assertRaisesRegex(d.Blocked, "no patched version"):
                d.patched("Lib", "6.0.10", url)

    def test_diagnosis_reports_only_upgrade_regressions(self):
        def report(functional, *lines):
            return {"scenario": "GraphApi", "build": "PASS", "functional": functional, "diagnostics": list(lines),
                    "tests": [{"name": "t", "outcome": "Passed" if functional == "PASS" else "Failed"}]}
        base = [report("PASS", "a.cs(1,2): warning CS1: old")]
        result = diagnose.compare(base, [report("FAIL", "a.cs(9,2): warning CS1: old", "a.cs(3,4): warning CS2: new")])
        self.assertEqual(["a.cs(3,4): warning CS2: new"], result["newDiagnostics"])
        self.assertEqual("t", result["failures"][0]["tests"][0]["name"])
        with self.assertRaisesRegex(d.Blocked, "trusted base fails"):
            diagnose.compare([report("FAIL")], base)


class Candidate(unittest.TestCase):
    def setUp(self):
        runs = ROOT / "maintenance" / ".test-runs"
        runs.mkdir(exist_ok=True)
        scratch = tempfile.TemporaryDirectory(dir=runs)
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)
        previous = Path.cwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, previous)
        for path, data in CONTENTS.items():
            f = Path(path)
            f.parent.mkdir(parents=True)
            f.write_bytes(data)
        self.source = next(iter(d.PROJECTS)).rsplit("/", 1)[0] + "/Program.cs"
        self.generated = self.source.replace("Program.cs", "Properties/AssemblyInfo.cs")
        for path in (self.source, self.generated, "tests/sample/Test.cs"):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(b"class A\n{\n    int x = Old();\n}\n")
        self.git("init", "--quiet")
        self.git("config", "core.autocrlf", "true")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip().decode()
        self.plan = plan(base=self.base)

    def git(self, *args):
        return subprocess.check_output(["git", *args], stderr=subprocess.PIPE)

    def test_apply_and_independent_check_before_and_after_staging(self):
        d.apply(self.plan)
        d.check(self.plan, self.base)
        self.git("add", "-u")
        d.check(self.plan, self.base)
        for p in d.PROJECTS:
            self.assertEqual({"99.0.0"}, set(d.inventory(Path(p).read_bytes(), p).values()))

    def edits(self, path=None, before="Old()", after="New()"):
        path = path or self.source
        return {"base": self.base, "reason": "r", "plan": [{"path": path, "reason": "API changed"}],
                "edits": [{"path": path, "before": before, "after": after}]}

    def test_planned_source_edit_is_applied_and_checked_exactly(self):
        d.apply(self.plan, self.edits())
        self.assertIn(b"New()", Path(self.source).read_bytes())
        d.check(self.plan, self.base, self.edits())
        with self.assertRaisesRegex(d.Blocked, "out-of-policy"):
            d.check(self.plan, self.base)
        Path(self.source).write_bytes(Path(self.source).read_bytes() + b"// extra\n")
        with self.assertRaisesRegex(d.Blocked, "differ from the proposal"):
            d.check(self.plan, self.base, self.edits())

    def test_unsafe_or_unplanned_edits_are_rejected(self):
        unplanned = self.edits()
        unplanned["plan"] = []
        unfinished = self.edits()
        unfinished["edits"] = []
        for bad in (self.edits("tests/sample/Test.cs"), self.edits(self.generated), self.edits("../x.cs"),
                    self.edits(next(iter(d.PROJECTS))), self.edits(before="missing"), self.edits(before="l"),
                    dict(self.edits(), base=BASE), unplanned, unfinished):
            with self.assertRaises(d.Blocked):
                d.apply(self.plan, bad)

    def test_required_dependency_is_bounded(self):
        path = next(iter(d.PROJECTS))
        old = d.literal_pin(CONTENTS[path], "Newtonsoft.Json")
        self.plan["required"] = [{"path": path, "package": "Newtonsoft.Json", "old": old, "new": "99.1.0"}]
        d.apply(self.plan)
        d.check(self.plan, self.base)
        for field, value in (("new", "1.0.0"), ("package", "Unused.Package"), ("package", d.CLIENT)):
            bad = copy.deepcopy(self.plan)
            bad["required"][0][field] = value
            with self.assertRaises(d.Blocked):
                d.validated(bad, self.base)

    def test_patched_transitive_dependency_is_added_exactly(self):
        for path in d.PROJECTS:
            self.plan["additions"] = [{"path": path, "package": "Patched.Lib", "resolved": "1.0.0", "new": "1.0.1",
                                       "advisories": ["https://github.com/advisories/ghsa-aaaa-bbbb-cccc"]}]
            d.apply(self.plan)
            d.check(self.plan, self.base)
            ET.parse(path)
            self.git("checkout", "--", ".")
        for package, new in ((d.CLIENT, "1.0.1"), ("newtonsoft.json", "99.0.0"), ("Patched.Lib", "1.0.0")):
            bad = copy.deepcopy(self.plan)
            bad["additions"][0].update(path=next(iter(d.PROJECTS)), package=package, new=new)
            with self.assertRaises(d.Blocked):
                d.validated(bad, self.base)

    def test_repair_requires_a_fix_and_keeps_a_passing_one(self):
        def run(failures, previous, *answers):
            with tempfile.TemporaryDirectory(dir=self.repo.parent) as folder:
                evidence, candidate = Path(folder, "evidence"), Path(folder, "candidate")
                evidence.mkdir(), candidate.mkdir()
                (evidence / "diagnostics.json").write_text(json.dumps({"failures": failures}))
                agent = FakeAgent(*answers)
                agent.root = Path(folder, "agent")
                with contextlib.redirect_stdout(io.StringIO()):
                    return agents.repair(self.plan, candidate, evidence, previous, lambda: agent)
        fix = self.edits()
        diagnosis = {"reason": "r", "changes": fix["plan"]}
        self.assertEqual(fix, run(["broken"], None, diagnosis, {"edits": fix["edits"]}))
        self.assertEqual(fix, run([], fix))
        self.assertEqual([], run([], None, {"reason": "compatible", "changes": []})["edits"])
        with self.assertRaisesRegex(d.Blocked, "must address"):
            run(["broken"], None, {"reason": "r", "changes": []})

    def test_extra_content_in_selected_project_rejected(self):
        d.apply(self.plan)
        path = Path(next(iter(d.PROJECTS)))
        path.write_bytes(path.read_bytes().replace(b"Newtonsoft.Json", b"Other.Json"))
        with self.assertRaisesRegex(d.Blocked, "non-version edit"):
            d.check(self.plan, self.base)

    def test_index_only_unapproved_edits_are_rejected(self):
        d.apply(self.plan)
        path = Path(next(iter(d.PROJECTS)))
        approved = path.read_bytes()
        path.write_bytes(approved + b"<!-- unapproved -->\n")
        self.git("add", "-u")
        path.write_bytes(approved)
        with self.assertRaisesRegex(d.Blocked, "mixed staged"):
            d.check(self.plan, self.base)

    def test_partial_or_out_of_scope_candidate_rejected(self):
        with self.assertRaisesRegex(d.Blocked, "file set"):
            d.check(self.plan, self.base)
        d.apply(self.plan)
        Path("other").write_text("extra")
        with self.assertRaisesRegex(d.Blocked, "untracked"):
            d.check(self.plan, self.base)
        self.git("add", ".")
        with self.assertRaisesRegex(d.Blocked, "out-of-policy"):
            d.check(self.plan, self.base)

    def test_tampered_instructions_and_stale_apply_rejected(self):
        self.plan["changes"][0]["path"] = "../outside"
        with self.assertRaisesRegex(d.Blocked, "instructions differ"):
            d.apply(self.plan)
        self.plan = plan(base=self.base)
        path = Path(next(iter(d.PROJECTS)))
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(d.Blocked, "differs from base"):
            d.apply(self.plan)

    def test_publication_recheck_stops_on_new_overlap_or_changed_release(self):
        def recheck(overlap=(), listed=("99.0.0",)):
            with patch.object(d, "remote_base", return_value=("master", self.base)), \
                 patch.object(d, "stable_versions", return_value=list(listed)), \
                 patch.object(d, "published", side_effect=release), \
                 patch.object(d, "overlaps", return_value=list(overlap)):
                d.recheck(self.plan, None, REPO, self.base)
        recheck()
        with self.assertRaises(d.Overlap):
            recheck(overlap=[17])
        with self.assertRaisesRegex(d.Blocked, "no longer listed"):
            recheck(listed=["98.0.0"])


if __name__ == "__main__":
    unittest.main()
