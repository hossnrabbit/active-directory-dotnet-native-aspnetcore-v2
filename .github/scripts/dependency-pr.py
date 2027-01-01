"""Fill the repository PR template from the validated plan, edits and advisory audit."""
import json
import os
from pathlib import Path
import sys
import textwrap

plan, edits, audit = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
template = Path(".github/PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")
run = f"https://github.com/{plan['repo']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"


def quoted(text):
    """Agent text is untrusted: a code block prevents mentions, links and markup."""
    lines = [w for line in text.replace("`", "'").splitlines() for w in textwrap.wrap(line, 110) or [""]]
    return "```text\n" + "\n".join(lines) + "\n```"


changes = "\n".join(f"* `{c['path']}`: {c['package']} {c['old']} -> {c['new']}"
                    for c in plan["changes"] + plan["required"])
for a in plan["additions"]:
    links = ", ".join(f"[{u.rsplit('/', 1)[1].upper()}]({u})" for u in a["advisories"])
    changes += (f"\n* `{a['path']}`: add {a['package']} {a['new']}. The update would otherwise restore "
                f"vulnerable {a['resolved']} transitively ({links}).")
template = template.replace("* ...", changes, 1).replace("[ ] No", "[x] No")
template = template.replace("[ ] Other... Please describe:", "[x] Other: Dependency maintenance")
template = template.replace("git clone [repo-address]", f"git clone https://github.com/{plan['repo']}.git")
template = template.replace("cd [repo-name]", f"cd {plan['repo'].split('/')[1]}")
template = template.replace("git checkout [branch-name]\nnpm install", "git checkout " + os.environ["BRANCH"])
template = template.replace("```\n```", "```powershell\n.\\tests\\sample\\run.ps1\n```")
template = template.replace("* ...", f"* Review the [validated build, tests and release evidence]({run}) on base `{plan['base']}`.")

body = [template, f"\n### Validation\n\n* `.\\tests\\sample\\run.ps1`: passed (both solutions built, all credential-free API tests passed).\n"
        f"* NuGet advisories in the four sample projects: {audit['baseline']} on the base, "
        f"{audit['candidate']} on this change, none new or worse.\n"
        "* Not run: desktop interactive sign-in and the protected live lab."]

body.append("\n### Source changes\n")
if edits["plan"]:
    body.append("Written by an AI implementer from a separate AI diagnosis of this upgrade. Review them carefully.\n")
    for item in edits["plan"]:
        body.append(f"* `{item['path']}`\n\n{quoted(item['reason'])}\n")
else:
    body.append("None. The samples built and passed their tests with version changes only.")
body.append(f"\nAI upgrade diagnosis:\n\n{quoted(edits['reason'])}")

body.append("\n### Releases\n")
seen = set()
for package, item in sorted(plan["evidence"].items()):
    if item["release"] in seen:
        continue
    seen.add(item["release"])
    line = f"* [{package} {item['version']}]({item['release']}), built from `{item['commit']}`."
    if item["unreleased"]:
        repo = item["release"].split("/releases/")[0]
        missing = ", ".join(f"[`{c[:7]}`]({repo}/commit/{c})" for c in item["unreleased"])
        line += f" The release tag also contains commits that are **not in the package**: {missing}."
    body.append(line)
for repo, versions in sorted(plan["excluded"].items()):
    body.append(f"* {', '.join(versions)} of {repo} failed the restore or advisory check, so an earlier release was used.")
body.append(f"\nAI version rationale:\n\n{quoted(plan['rationale'])}")
print("\n".join(body))