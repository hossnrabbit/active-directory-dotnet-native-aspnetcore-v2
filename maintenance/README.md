# Identity dependency maintenance

Python 3.12+, Git, `gh` and the .NET 9 SDK, run from the repository root. Nothing here pushes or opens PRs;
only the workflow's publisher job does. See the [runbook](../docs/maintenance-harness.md).

| File | Role |
|---|---|
| [`dependencies.py`](dependencies.py) | Release evidence, exact pins, bounded edits, scope check, publication recheck |
| [`agents.py`](agents.py) | AI version planner, AI upgrade planner and separate AI implementer, with their validators |
| [`audit.py`](audit.py) | NuGet advisories for the four sample projects, compared with the exact base |
| [`diagnose.py`](diagnose.py) | Base and candidate builds/tests, new diagnostics and SDK API evidence (Windows) |

```
python -m unittest discover -s maintenance -p "test_*.py" -v
python maintenance/dependencies.py apply --plan PLAN [--edits EDITS]
python maintenance/dependencies.py check --plan PLAN [--edits EDITS] --base BASE_SHA
python maintenance/audit.py --base-root BASE_CHECKOUT --output AUDIT
```

Keep PLAN and EDITS outside the checkout. Both are in the workflow artifacts (`candidate`, `edits-1`, `edits-2`,
`validated`), so a maintainer can reproduce any candidate offline. A nonzero exit means stop.

## Rules enforced by code, not by the agents

* **Versions.** Only the two newest listed stable releases that verify are offered to the planner. The package must
  come from the official repository and match a published GitHub release. Its source commit must be the release tag,
  or an ancestor at most 10 commits behind it: MSAL.NET often tags after building. The PR lists any tagged commits
  that are missing from the package. All packages from one repository move to the same version, never down.
* **Scope.** Version pins already present in the four projects, and production `.cs` files that the upgrade planner
  named. Tests, tooling, configuration, `Properties/`, runtimes and unused packages cannot change.
* **Required dependencies.** A non-identity pin moves only when NuGet reports it as too low (NU1605) for the update.
* **Patched transitive packages.** If the update would bring in a vulnerable transitive package, the project gets a
  direct reference to the first patched version named by the GitHub advisory. The audit then runs again. Only
  packages already in the restored graph qualify.
* **Advisories.** New or more severe findings block, at any severity. So does a restore that did not run the audit or
  could not reach advisory data.
* **Lockfiles.** The repository has none. If one is added, planning stops until the updater can refresh it.
