"""Release evidence and bounded candidate tools for the four executable samples."""

import argparse
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile


MSAL = "AzureAD/microsoft-authentication-library-for-dotnet"
IDWEB = "AzureAD/microsoft-identity-web"
CLIENT = "Microsoft.Identity.Client"
WEB = "Microsoft.Identity.Web"
PACKAGES = {
    CLIENT: MSAL, CLIENT + ".Desktop": MSAL, CLIENT + ".Extensions.Msal": MSAL,
    WEB: IDWEB, WEB + ".MicrosoftGraph": IDWEB,
}
PROJECTS = {
    f"{chapter}/{project}/{project}.csproj": framework
    for chapter in ("1. Desktop app calls Web API", "2. Web API now calls Microsoft Graph")
    for project, framework in (("TodoListClient", "net472"), ("TodoListService", "net9.0"))
}
NUGET = "https://api.nuget.org"
REG = NUGET + "/v3/registration5-gz-semver2"
STABLE = r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2,3}"
SHA = r"[0-9a-f]{40}"
MAX_GAP = 10


class Blocked(ValueError):
    pass


class Overlap(Blocked):
    pass


ERRORS = (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, EOFError,
          http.client.HTTPException, subprocess.SubprocessError, ET.ParseError, zipfile.BadZipFile)


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def version(v):
    require(isinstance(v, str) and re.fullmatch(STABLE, v), f"unsupported stable pin: {v}")
    parts = tuple(map(int, v.split(".")))
    return parts + (0,) * (4 - len(parts))


def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=100)
    require(result.returncode == 0, f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result.stdout


def git(*args):
    return run("git", *args)


def github(route, paginate=False):
    flags = ["--paginate", "--slurp"] if paginate else []
    value = json.loads(run("gh", "api", "--hostname", "github.com", *flags, route))
    return [item for page in value for item in page] if paginate else value


def fetch(url, limit):
    require(url.startswith(NUGET + "/"), "unexpected NuGet host")
    with urllib.request.urlopen(url, timeout=40) as response:
        require(response.geturl().startswith(NUGET + "/"), "unexpected NuGet redirect")
        stream = response
        if response.headers.get("Content-Encoding", "").lower() == "gzip":
            stream = gzip.GzipFile(fileobj=response)
        data = stream.read(limit + 1)
    require(len(data) <= limit, "NuGet evidence exceeds size limit")
    return data


def stable_versions(package, get_json=None):
    """Listed stable versions, newest first."""
    get_json = get_json or (lambda url: json.loads(fetch(url, 16_000_000)))
    prefix = f"{REG}/{package.lower()}/"
    index = get_json(prefix + "index.json")
    require(len(index["items"]) == index["count"] > 0, "incomplete NuGet registration")
    versions = []
    for page in index["items"]:
        if "items" not in page:
            require(page["@id"].startswith(prefix + "page/"), "unexpected NuGet registration page")
            page = get_json(page["@id"])
        require(len(page["items"]) == page["count"] > 0, "incomplete NuGet registration page")
        for item in page["items"]:
            entry = item["catalogEntry"]
            require(entry["id"].lower() == package.lower(), "mismatched NuGet registration")
            v = entry["version"]
            if "-" in v:
                continue
            require(type(entry["listed"]) is bool, "missing NuGet listing evidence")
            if entry["listed"]:
                version(v)
                versions.append(v)
    require(versions, f"no listed stable release: {package}")
    return sorted(versions, key=version, reverse=True)


def unreleased_commits(repo, built, tagged):
    """Commits in the release tag that the package was built without.

    MSAL.NET often tags a changelog commit after building. Accept only a build
    that the tag provably contains, and keep the difference for reviewers.
    """
    if built == tagged:
        return []
    diff = github(f"repos/{repo}/compare/{built}...{tagged}")
    require(diff["status"] == "ahead" and diff["behind_by"] == 0
            and diff["merge_base_commit"]["sha"] == built
            and len(diff["commits"]) == diff["ahead_by"] <= MAX_GAP,
            "package source commit is not in the release tag history")
    return [c["sha"] for c in diff["commits"]]


def published(package, v):
    slug = package.lower()
    url = f"{NUGET}/v3-flatcontainer/{slug}/{v}/{slug}.{v}.nupkg"
    data = fetch(url, 40_000_000)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        specs = [i for i in archive.infolist() if i.filename.lower() == slug + ".nuspec"]
        require(len(specs) == 1 and specs[0].file_size < 1_000_000, "missing package manifest")
        metadata = ET.fromstring(archive.read(specs[0])).find("{*}metadata")
        require(metadata is not None and
                metadata.findtext("{*}id", "").lower() == slug and
                metadata.findtext("{*}version") == v, "package identity differs from registration")
        origin = metadata.find("{*}repository")
        repo = PACKAGES[package]
        require(origin is not None and origin.get("type") == "git" and
                origin.get("url", "").rstrip("/").removesuffix(".git").lower() ==
                f"https://github.com/{repo}".lower(), f"unverified package repository: {package}")
        commit = origin.get("commit", "")
        require(re.fullmatch(SHA, commit), f"missing source commit: {package}")
        frameworks = sorted({m[1].lower() for i in archive.infolist() if i.file_size > 0
                             and (m := re.fullmatch(r"(?:ref|lib)/([^/]+)/[^/]+\.dll", i.filename, re.I))})
    release = github(f"repos/{repo}/releases/tags/{v}")
    require(release["tag_name"] == v and release["draft"] is False and
            release["prerelease"] is False and release["published_at"], "not a published stable release")
    tag = github(f"repos/{repo}/git/ref/tags/{v}")["object"]
    if tag["type"] == "tag" and re.fullmatch(SHA, tag["sha"]):
        tag = github(f"repos/{repo}/git/tags/{tag['sha']}")["object"]
    require(tag["type"] == "commit" and re.fullmatch(SHA, tag["sha"]), f"unresolved release tag: {package}")
    return {"version": v, "url": url, "sha256": hashlib.sha256(data).hexdigest(),
            "release": f"https://github.com/{repo}/releases/tag/{v}", "commit": commit,
            "tag": tag["sha"], "unreleased": unreleased_commits(repo, commit, tag["sha"]),
            "frameworks": frameworks}


def compatible(target, assets):
    if "netstandard2.0" in assets:
        return True
    if target == "net472":
        return any(x in assets for x in ("net45", "net451", "net452", "net46", "net461",
                                          "net462", "net47", "net471", "net472"))
    return target == "net9.0" and any(x in assets for x in (
        "netstandard2.1", "net5.0", "net6.0", "net7.0", "net8.0", "net9.0"))


def inventory(data, path):
    root = ET.fromstring(data)
    properties = root.findall("{*}PropertyGroup")
    tfms = [(x.tag.split("}")[-1], x.text) for group in properties for x in group
            if x.tag.split("}")[-1] in ("TargetFramework", "TargetFrameworks", "TargetFrameworkVersion")]
    target = PROJECTS[path]
    allowed = [[("TargetFramework", target)]]
    if target == "net472":
        allowed.append([("TargetFrameworkVersion", "v4.7.2")])
    require(tfms in allowed, f"runtime policy changed: {path}")
    result = {}
    for group in root.iter():
        for node in group.findall("{*}PackageReference"):
            package = node.get("Include") or node.get("Update") or ""
            if not package.lower().startswith("microsoft.identity"):
                continue
            require(package in PACKAGES and group in root.findall("{*}ItemGroup")
                    and not group.attrib and set(node.attrib) <= {"Include", "Version"}
                    and node.get("Include") == package, f"unsupported identity reference: {package}")
            children = list(node)
            if "Version" in node.attrib:
                require(not children, f"ambiguous pin: {package}")
                pin = node.get("Version")
            else:
                require(len(children) == 1 and children[0].tag.split("}")[-1] == "Version"
                        and not children[0].attrib and not list(children[0]), f"not a literal pin: {package}")
                pin = children[0].text
            version(pin)
            require(package not in result, f"duplicate identity reference: {package}")
            result[package] = pin
    require(result, f"no direct identity references: {path}")
    return result


def baseline(base):
    require(re.fullmatch(SHA, base), "expected a full base commit SHA")
    return {path: git("show", f"{base}:{path}") for path in PROJECTS}


def remote_base(repo):
    require(re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", repo or ""), "invalid repository")
    branch = github(f"repos/{repo}")["default_branch"]
    sha = github(f"repos/{repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}")["object"]["sha"]
    return branch, sha


def overlaps(repo, branch, paths):
    pulls = github(f"repos/{repo}/pulls?state=open&base={urllib.parse.quote(branch, safe='')}&per_page=100",
                   paginate=True)
    matches = []
    for pr in pulls:
        route = f"repos/{repo}/pulls/{int(pr['number'])}"
        detail = github(route)
        require(detail["head"]["sha"] == pr["head"]["sha"], "PR changed during overlap check")
        files = github(route + "/files?per_page=100", paginate=True)
        require(len(files) == detail["changed_files"] and len(files) <= 3000, "incomplete PR file list")
        if any(f["filename"] in paths or f.get("previous_filename") in paths for f in files):
            matches.append(pr["number"])
    return sorted(matches)


def identity_pins(contents):
    return {path: inventory(data, path) for path, data in contents.items()}


def release_options(contents, excluded=None, versions=stable_versions, evidence=published):
    """Up to two verified releases per repository, newest first; empty when current."""
    excluded = excluded or {}
    pins = identity_pins(contents)
    options = {}
    for repo in sorted(set(PACKAGES.values())):
        used = {(path, p): v for path, item in pins.items() for p, v in item.items() if PACKAGES[p] == repo}
        if not used:
            continue
        packages = sorted({p for _, p in used})
        listed = [versions(p) for p in packages]
        # Packages built from one repository release together and depend on each other exactly.
        common = [v for v in listed[0] if all(v in other for other in listed[1:])]
        current = [version(v) for v in used.values()]
        newer = [v for v in common if version(v) >= max(current) and version(v) > min(current)]
        verified, rejected = [], []
        for v in [v for v in newer if v not in excluded.get(repo, [])][:4]:
            try:
                found = {p: evidence(p, v) for p in packages}
                for path, p in used:
                    require(compatible(PROJECTS[path], found[p]["frameworks"]),
                            f"{p} {v}: no supported asset for {PROJECTS[path]}")
            except Blocked as exc:
                rejected.append(f"{v}: {exc}")
                continue
            except urllib.error.HTTPError as exc:
                require(exc.code == 404, f"NuGet evidence unavailable: HTTP {exc.code}")
                rejected.append(f"{v}: package content is not available")
                continue
            verified.append({"version": v, "packages": found})
            if len(verified) == 2:
                break
        require(verified or not newer, f"no verified compatible release of {repo}: " + "; ".join(rejected))
        if verified:
            options[repo] = {"releases": verified, "rejected": rejected}
    return options


def changes_for(contents, evidence):
    changes = []
    for path, pins in sorted(identity_pins(contents).items()):
        for package, old in sorted(pins.items()):
            if package not in evidence:
                continue
            item = evidence[package]
            new = item["version"]
            require(version(new) >= version(old), f"update would downgrade {package} in {path}")
            require(compatible(PROJECTS[path], item["frameworks"]),
                    f"{package} {new}: no supported asset for {PROJECTS[path]}")
            if version(new) > version(old):
                changes.append({"path": path, "package": package, "old": old, "new": new})
    return changes


def select(contents, options, updates):
    """Independently turn an agent's proposed updates into exact pins and evidence."""
    require(isinstance(updates, list) and updates, "proposal must list every eligible update")
    chosen = {}
    for item in updates:
        require(isinstance(item, dict) and set(item) == {"path", "package", "new"}
                and item["package"] in PACKAGES and item["path"] in contents, "invalid proposed update")
        repo = PACKAGES[item["package"]]
        require(chosen.setdefault(repo, item["new"]) == item["new"], f"use one version for all packages from {repo}")
    evidence = {}
    for repo, option in options.items():
        match = [r for r in option["releases"] if r["version"] == chosen.get(repo)]
        require(match, f"choose one of the verified releases of {repo}")
        evidence.update(match[0]["packages"])
    require(set(chosen) == set(options), "proposal includes a repository without a verified update")
    changes = changes_for(contents, evidence)
    key = lambda c: (c["path"], c["package"], c["new"])
    require(len(updates) == len(changes) and sorted(map(key, updates)) == sorted(map(key, changes)),
            "proposal must contain exactly the packages below the chosen version in each project")
    return evidence, changes


def literal_pin(data, package):
    found = list(pattern(package).finditer(data))
    require(len(found) == 1, f"no single literal pin: {package}")
    return found[0][2].decode()


def in_range(v, expression):
    """Whether a version is inside a GitHub advisory range such as '>= 8.0.0, <= 8.0.4'."""
    compare = {"=": int.__eq__, ">": int.__gt__, ">=": int.__ge__, "<": int.__lt__, "<=": int.__le__}
    for part in expression.split(","):
        operator, _, bound = part.strip().partition(" ")
        require(operator in compare, "unrecognized advisory range")
        a, b = version(v), version(bound.strip())
        if not compare[operator]((a > b) - (a < b), 0):
            return False
    return True


def patched(package, resolved, advisories):
    """Lowest version that GitHub's advisories say fixes the resolved one, if NuGet lists it."""
    floor = resolved
    for url in advisories:
        name = url.rsplit("/", 1)[1]
        require(re.fullmatch(r"ghsa(-[0-9a-z]{4}){3}", name, re.I), "unrecognized advisory")
        fixes = [v["first_patched_version"] for v in github(f"advisories/{name}")["vulnerabilities"]
                 if v["package"]["ecosystem"] == "nuget" and v["package"]["name"].lower() == package.lower()
                 and in_range(resolved, v["vulnerable_version_range"])]
        require(fixes and all(fixes), f"no patched version of {package} {resolved} for {name}")
        floor = max([floor, *fixes], key=version)
    require(version(floor) > version(resolved) and floor in stable_versions(package),
            f"patched version of {package} is not listed")
    return floor


def reference(addition):
    return f'<PackageReference Include="{addition["package"]}" Version="{addition["new"]}" />'.encode()


def add_references(data, additions):
    """Insert each patched transitive package on its own line before the first identity reference."""
    for a in additions:
        first = min(m.start() for p in PACKAGES for m in pattern(p).finditer(data))
        line = data.rfind(b"\n", 0, first) + 1
        indent = data[line:first]
        require(not indent.strip(), "identity reference does not start its line")
        newline = b"\r\n" if data[:line].endswith(b"\r\n") else b"\n"
        data = data[:line] + indent + reference(a) + newline + data[line:]
    return data


def validated(plan, base):
    require(plan["schema"] == 2 and plan["status"] == "update" and not plan["overlap"]
            and plan["base"] == base, "not an update plan for the trusted base")
    contents = baseline(base)
    changes = changes_for(contents, plan["evidence"])
    require(changes and changes == plan["changes"], "candidate instructions differ from inventory/evidence")
    seen = set()
    for c in plan["required"]:
        key = (c["path"], c["package"])
        require(set(c) == {"path", "package", "old", "new"} and key not in seen
                and c["path"] in selected(changes) and not c["package"].lower().startswith("microsoft.identity")
                and literal_pin(contents[c["path"]], c["package"]) == c["old"]
                and version(c["new"]) > version(c["old"]), "invalid required dependency update")
        seen.add(key)
    for a in plan["additions"]:
        key = (a["path"], a["package"])
        require(set(a) == {"path", "package", "resolved", "new", "advisories"} and key not in seen
                and a["path"] in selected(changes) and a["advisories"]
                and re.fullmatch(r"[A-Za-z0-9_.-]+", a["package"])
                and not a["package"].lower().startswith("microsoft.identity")
                and f'"{a["package"]}"'.lower().encode() not in contents[a["path"]].lower()
                and version(a["new"]) > version(a["resolved"]), "invalid patched dependency")
        seen.add(key)
    return contents, changes + plan["required"]


def pattern(package):
    name = re.escape(package.encode())
    return re.compile(rb'(<PackageReference\s+Include="' + name +
                      rb'"(?:\s+Version="|>\s*<Version>))(' + STABLE.encode() +
                      rb')("(?=\s*/>)|</Version>(?=\s*</PackageReference>))')


def normalize(data):
    return data.replace(b"\r\n", b"\n")


def selected(changes):
    return {change["path"] for change in changes}


def sources(base):
    """Production C# the implementer may edit. Tests, tooling, config and generated code are excluded."""
    result = {}
    for entry in git("ls-tree", "-r", "-z", base).split(b"\0")[:-1]:
        info, name = entry.split(b"\t", 1)
        path = name.decode("utf-8")
        if (info.startswith(b"100644 blob") and path.endswith(".cs") and "/Properties/" not in path
                and any(path.startswith(p.rsplit("/", 1)[0] + "/") for p in PROJECTS)):
            result[path] = git("show", f"{base}:{path}").decode("utf-8")
    return result


def planned_paths(plan, source):
    require(isinstance(plan, list) and len(plan) <= 10, "invalid agent plan")
    paths = []
    for item in plan:
        require(isinstance(item, dict) and item.get("path") in source and item["path"] not in paths
                and isinstance(item.get("reason"), str) and 0 < len(item["reason"].strip()) <= 2000,
                "each planned change needs one exact editable source path and a reason")
        paths.append(item["path"])
    return set(paths)


def edited(record, base, source):
    """Render agent edits in memory; every planned file must change and nothing else may."""
    require(record["base"] == base and isinstance(record["edits"], list) and len(record["edits"]) <= 40,
            "invalid agent edits or base")
    planned = planned_paths(record["plan"], source)
    files = {}
    for edit in record["edits"]:
        require(isinstance(edit, dict) and set(edit) == {"path", "before", "after"}
                and all(isinstance(v, str) for v in edit.values()), "invalid implementer edit")
        path, before, after = edit["path"], edit["before"].replace("\r\n", "\n"), edit["after"].replace("\r\n", "\n")
        require(path in planned and before.strip() and before != after and "\0" not in after
                and len(before) + len(after) <= 24_000, "invalid implementer edit")
        text = files.get(path, source[path])
        require(text.count(before) == 1, f"edit must match exactly one source span: {path}")
        files[path] = text.replace(before, after)
    require(set(files) == planned and all(files[p] != source[p] for p in files), "missing planned change")
    return files


def set_pins(data, changes):
    for c in changes:
        require(literal_pin(data, c["package"]) == c["old"], "old version differs")
        data = pattern(c["package"]).sub(lambda m: m[1] + c["new"].encode() + m[3], data)
    return data


def render(plan, edits, base):
    contents, changes = validated(plan, base)
    outputs = {path: add_references(set_pins(contents[path], [c for c in changes if c["path"] == path]),
                                    [a for a in plan["additions"] if a["path"] == path])
               for path in selected(changes)}
    originals = {path: contents[path] for path in outputs}
    if edits:
        source = sources(base)
        for path, text in edited(edits, base, source).items():
            outputs[path] = text.encode("utf-8")
            originals[path] = source[path].encode("utf-8")
    return originals, outputs, changes


def regular(path):
    file = Path(path)
    require(not file.is_symlink() and file.resolve() == Path.cwd() / file, f"not a regular checkout path: {path}")
    return file


def apply(plan, edits=None):
    originals, outputs, _ = render(plan, edits, git("rev-parse", "HEAD").decode().strip())
    for path in outputs:
        require(normalize(regular(path).read_bytes()) == normalize(originals[path]), f"sample differs from base: {path}")
    for path, data in outputs.items():
        Path(path).write_bytes(data)


def validate_bytes(path, old, candidate, changes):
    old_pins = inventory(old, path)
    new_pins = inventory(candidate, path)
    expected = dict(old_pins)
    for c in changes:
        if c["package"] in PACKAGES:
            expected[c["package"]] = c["new"]
    require(new_pins == expected, f"candidate package versions differ: {path}")
    # Mask approved version bytes in each input independently, not by running apply.
    def masked(data, field):
        for c in changes:
            match, *rest = pattern(c["package"]).finditer(data)
            require(not rest and match[2].decode() == c[field], "ambiguous candidate pin")
            data = data[:match.start(2)] + b"__PIN__" + data[match.end(2):]
        return normalize(data)
    require(masked(old, "old") == masked(candidate, "new"), f"non-version edit: {path}")


def check(plan, base, edits=None):
    originals, outputs, changes = render(plan, edits, base)
    expected = set(outputs)
    require(not git("ls-files", "--others", "--exclude-standard", "-z"), "untracked candidate files")
    require(not (git("diff", "--cached", "--name-only", "-z", base, "--") and
                 git("diff", "--name-only", "-z", "--")), "mixed staged and unstaged candidate")
    # Inspect the effective tree versus base, including already-committed changes.
    raw = git("diff", "--raw", "--no-renames", "--no-ext-diff", "--no-textconv", "-z", base, "--")
    fields = raw.split(b"\0")[:-1]
    paths = set()
    for info, pathname in zip(fields[::2], fields[1::2]):
        mode, newmode, _, _, status = info.split()
        path = pathname.decode("utf-8")
        require(mode == b":100644" and newmode == b"100644" and status == b"M"
                and path in expected, f"out-of-policy candidate change: {path}")
        paths.add(path)
    require(paths == expected, "candidate file set does not equal the plan")
    for path in paths:
        data = regular(path).read_bytes()
        if path in PROJECTS:
            pins_only = data
            for a in plan["additions"]:
                if a["path"] == path:
                    require(pins_only.count(reference(a)) == 1, "missing or repeated patched dependency")
                    pins_only = re.sub(rb"[ \t]*" + re.escape(reference(a)) + rb"\r?\n", b"", pins_only)
            validate_bytes(path, originals[path], pins_only, [c for c in changes if c["path"] == path])
        require(normalize(data) == normalize(outputs[path]), f"candidate bytes differ from the proposal: {path}")


def recheck(plan, edits, repo, base):
    """Refresh everything that could have changed since planning, without a new agent decision."""
    require(repo == plan["repo"], "publication repository differs from plan")
    require((plan["branch"], base) == remote_base(repo), "trusted base is not the remote default branch tip")
    for package, item in plan["evidence"].items():
        require(item["version"] in stable_versions(package), f"release is no longer listed: {package}")
        require(published(package, item["version"]) == item, f"release evidence changed: {package}")
    for a in plan["additions"]:
        require(patched(a["package"], a["resolved"], a["advisories"]) == a["new"], "advisory evidence changed")
    prs = overlaps(repo, plan["branch"], set(render(plan, edits, base)[1]))
    if prs:
        raise Overlap("open PR now overlaps: " + ", ".join(f"#{n}" for n in prs))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    for name in ("apply", "check", "recheck"):
        sub = subs.add_parser(name)
        sub.add_argument("--plan", type=Path, required=True)
        sub.add_argument("--edits", type=Path)
        if name != "apply":
            sub.add_argument("--base", required=True)
        if name == "recheck":
            sub.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    args = parser.parse_args(argv)
    try:
        require(Path.cwd().resolve() == Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve(),
                "run from the candidate repository root")
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        edits = json.loads(args.edits.read_text(encoding="utf-8")) if args.edits else None
        if args.command == "apply":
            apply(plan, edits)
        else:
            check(plan, args.base, edits)
            if args.command == "recheck":
                recheck(plan, edits, args.repo, args.base)
    except Overlap as exc:
        print(f"skip: {exc}")
        return 3
    except ERRORS as exc:
        print(f"blocked: {exc}", file=sys.stderr)
        return 1
    print(f"{args.command}: passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
