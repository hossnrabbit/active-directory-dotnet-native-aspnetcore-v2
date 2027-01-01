# Sample CI and identity dependency maintenance

Inventory baseline: upstream `master` at `287e1c11c2c0a9713627063df7d90d3d00c8cfb2`.
Design reference: [maintenance harness, publisher and Azure pipeline at 6d7240e](https://github.com/Azure-Samples/active-directory-aspnetcore-webapp-openidconnect-v2/tree/6d7240ee0aebf52c260a26e65c6d212d643468f1).
The updater uses AI to choose versions and adapt source code. Deterministic code decides what is acceptable and publishes it.

| Sample / entry | Direct identity dependencies (NuGet.org) | Runtime / command on Windows | Expected behavior | Lab resources / coverage |
|---|---|---|---|---|
| 1 WPF `MainWindow` | Microsoft.Identity.Client, .Desktop, .Extensions.Msal (4.67.2) | .NET Framework 4.7.2; `msbuild /r buildAllSlns.proj` | Silent or interactive sign-in, send delegated bearer to API | Public client + ordinary user; build; interactive GUI deferred |
| 1 Todo service | Microsoft.Identity.Web (3.6.2) | ASP.NET Core 9; `.\tests\sample\run.ps1` | Anonymous rejected; delegated POST/GET scoped to the caller | API exposing `access_as_user`; credential-free functional + protected live |
| 2 WPF `MainWindow` | Microsoft.Identity.Client and .Extensions.Msal (4.67.2), classic MSBuild child version elements | .NET Framework 4.7.2; same Windows build | Acquire delegated API token using API `/.default` | Same public client in same lab boundary; build; interactive GUI deferred |
| 2 Todo service | Microsoft.Identity.Web and .MicrosoftGraph (3.6.2) | ASP.NET Core 9; `.\tests\sample\run.ps1` | Delegated Todo POST reads Graph `/me` with `User.Read` and saves enriched title | API as confidential OBO client; mock Graph in PR, real Graph only in approved lab |
| 3 personal accounts, 4 PoP, 5 deployment | None | No independent project or solution | Documentation/extensions to preceding chapters | Deferred: no executable scenario to discover; no personal tenant or deployment provisioned |

No tracked NuGet locks, test projects, agent definitions or protected pipeline YAML in the inventory baseline. Keep the existing `.NET` workflow, solution aggregator and Dependabot. Non-identity packages (including Newtonsoft.Json and System.Drawing.Common) change only when NuGet requires it for the identity update. Restoring legacy targets is not an endorsement of their support lifecycle. Do not silently retarget to fix a restore or runtime failure.

## How the updater works

[Update MSAL and Microsoft.Identity.Web](../.github/workflows/maintenance-update.yml) runs every Monday and on demand from the default branch.

1. **Plan (Linux, AI).** Finds newer verified stable releases. Stops with `skip` when everything is current or any open PR touches the same projects. Otherwise an AI planner proposes versions from the verified releases and their notes. A trial restore checks them for conflicts and for new or worse advisories, and references patched versions of vulnerable transitive packages where they exist. If that still fails, the planner gets one more try with an earlier verified release that is still newer than today's pins.
2. **Test the version changes alone (Windows, no credentials).** Builds and tests the exact base and the candidate, then records only the differences plus SDK API changes.
3. **Adapt (Linux, AI).** An AI planner diagnoses the upgrade from that evidence. A separate AI implementer writes the edits it planned. If there are edits, they are tested and may be repaired **once**.
4. **Validate (Windows, no credentials, no AI).** Applies the final candidate to a clean checkout, then checks scope, advisories, builds and tests, and records the Git tree.
5. **Publish (Linux, App credentials only).** Rebuilds that exact tree without loading the projects, rechecks the base tip, releases and open PRs, and opens one PR. It never approves or merges.

Agents can only view and search copied public files. They have no shell, no network tools and no publication credentials. The [enforced rules](../maintenance/README.md#rules-enforced-by-code-not-by-the-agents) apply to everything they return.

The earlier-release fallback covers restore and advisory failures. If an update still breaks builds or tests after the repair, the run fails for a maintainer to look at; no PR opens.

## Setup

* **AI access.** Copilot requests must be allowed for the repository's Actions job token (`copilot-requests: write`). There is no AI secret.
* **Publisher.** Create environment `maintenance-publisher`, limited to the default branch. Add variable `MAINTENANCE_APP_CLIENT_ID` and secret `MAINTENANCE_APP_PRIVATE_KEY`. The GitHub App needs contents and pull requests write, and must be installed on this repository. Upstream accepts only the `id4s-sample-maintenance-automation` App. The acceptance fork accepts only the App named in its `FORK_MAINTENANCE_APP_SLUG` variable. There is no token fallback.
* **Dependabot.** [dependabot.yml](../.github/dependabot.yml) also updates `Microsoft.Identity*`. Its open PRs count as overlapping, so this updater skips until they are merged or closed. Once the publisher works, choose one: remove the `nuget` entry from Dependabot, or keep Dependabot as the primary updater.
* **Live coverage.** PR checks use mocked tokens and Graph. Desktop sign-in is not automated. Configure the [protected live pipeline](maintenance-lab.md) separately.

## When a run stops

| Result | Meaning |
|---|---|
| `skip: current` or `skip: overlap` | Nothing to do. The summary lists any overlapping PRs |
| Plan fails | Release, advisory or Copilot evidence is missing, or both releases were rejected |
| Diagnose fails with "trusted base fails its own checks" | Fix the default branch first |
| Validate fails | The update needs a maintainer. Artifacts hold the plan, edits and test results |
| Publish fails | App not installed or misconfigured, or the default branch moved. Rerun after fixing |

If the push succeeds but opening the PR fails, inspect and delete the `maintenance/identity-*` branch before rerunning. Before merging a generated PR, confirm its checks passed on the exact head commit and review any AI-written source changes.
