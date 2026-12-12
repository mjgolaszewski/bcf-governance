# Using BCF Governance

This is the canonical operator guide for installing and running BCF. The root
[README](../README.md) is an overview, [Architecture](ARCHITECTURE.md) explains
the design positions, and [CI authority](CI_AUTHORITY.md) owns provider-backed
certification. A governed repository's own commands belong in its installed
`docs/OPERATIONS.md` and gate contract.

## Profiles

- `lite` defaults to profile contract v1 and bootstraps a repository with `governance-validate` and
  `governance-exposure-scan`. It is the only profile allowed before the full
  application gate surface is known.
- Fresh `standard` installations default to profile contract v3 and require complete executable contracts for architecture, lint,
  type, test, contract, security, SBOM, scan, review, and runtime gates.
- Fresh `regulated` installations also use v3 and add trusted verifier keys, independent Critical/High review,
  permitted risk authorities, model-risk policy, and hotfix governance.

Standard and regulated profiles cannot represent a partially wired target.
Their complete profile configuration is validated before BCF mutates the
repository.

Project-specific required gates belong in that same configuration: `gates`
owns each executable contract and `gate_catalog` owns its unique target,
`required` status, command policy, and rationale. BCF rejects catalog entries
that override pack gates or lack an exact executable contract.

## CI graph ownership

Fresh Standard-v3 installations create `governance/ci-graph.yml` and require
explicit candidate and trusted runner mappings. The graph is the operator
interface for orchestration. Generated `.github/workflows/*.yml` files are
deterministic projections and must not be edited directly.

Use the canonical fixed-point operation after changing any governed source. The
specialized graph commands remain read-only diagnostics:

```bash
bcf reconcile --repo-root . --apply
bcf reconcile --repo-root . --check
bcf ci graph validate --repo-root .
bcf ci graph diagnose --repo-root . --format json
bcf ci graph explain --repo-root . --format json
bcf ci graph audit --repo-root . --format json
bcf ci graph diff --repo-root .
```

`reconcile --apply` runs semantic locks, exact test manifests, graph locks and
rendering, pack mirrors/manifests, and the current editorial audit in one stable
order until an entire round is byte-identical. Non-convergence fails closed.
When canonical projection changes trusted workflow bytes, the same operation
proves the complete projection in an isolated Git shadow, creates the mandatory
workflow-definition commit and its mechanically compiled authority commit, and
only then advances the current named or detached candidate. A failed or
ambiguous transition leaves the original commit, index, and working bytes
unchanged. Existing partially applied canonical projections resume; unexplained
workflow bytes fail closed. Unrelated workflows remain byte-identical.
`bcf ci adopt github --check|--apply`
uses the graph when present. The older label and producer arguments remain only
for profile-v1 adoption.

Before translating an established workflow set, capture a non-authoritative
exact inventory:

```bash
bcf ci graph import github \
  --repo-root . \
  --output governance/ci-workflow-inventory.yml \
  --write
```

The inventory retains normalized job definitions plus triggers, edges, runners,
permissions, matrices, artifacts, cleanup markers, concurrency, and authority
markers. Import does not authorize a migration or silently convert unsupported
behavior. Every existing job must map once to a core role or a registered
project extension before rendered workflows may replace existing bytes.

Standard's reference graph has one main-push authority; the ordinary governance
workflow remains directly callable for pull requests and exact-main reuse but
does not independently run on push. Scheduled controls remain scheduled
evidence and are not pull-request prerequisites. Hosted jobs are rejected when
their governed command contains polling, sleeping, leasing, or runner-wait
operations.

### Content-addressed preparation inputs

Fresh installations include `governance/evidence-storage.yml` with the
capability disabled. Enable it only after declaring the numeric repository
identity, a dedicated contents-write GitHub App, its protected environment and
credential references, a separate Administration-read settings credential,
freshness classes, reachability roots, and provider hard capability limits. Existing
repositories retain their project-owned storage contract (or its absence)
during normal upgrade.

Inspect that distinction before adoption or migration:

```bash
bcf evidence-store classify --repo-root . --output .artifacts/evidence-storage-topology.json # non-authoritative until retained by digest
bcf evidence-store migration-plan --repo-root . --output .artifacts/evidence-storage-migration.json # non-authoritative until retained by digest
```

Classification is derived from the canonical graph and contract as
`available_not_adopted`, `compact_run_evidence`, `durable`, `legacy`, `mixed`,
or `unknown`. Controller support alone never means adoption. The migration plan
is graph-digest-bound and non-mutating; it identifies exact legacy producers and
consumers but requires a reviewed object-boundary declaration where application
semantics cannot be derived. `unknown` blocks migration, and no plan authorizes
provider mutation or cleanup. Canonical preflight and reconcile run the same
classifier before evidence allocation.

The graph vocabulary is:

- one `durable-source` artifact with exact source paths, materialization
  targets, and freshness classes;
- one trusted, no-checkout `durable_publish` job that exclusively transforms
  that source into a `durable-reference`;
- consumers of the compact reference, never of the transient source; and
- a non-authoritative, ignored `.artifacts/` materialization root that cannot
  overlap another declared output or durable input.

After editing the contract and graph, lock and render them mechanically. The
candidate producer derives its handoff from ambient GitHub identity; callers
do not provide commit, tree, workflow, job, or producer identity:

```bash
bcf evidence-store validate --repo-root .
bcf reconcile --repo-root . --apply
bcf ci graph validate --repo-root .
```

Generated CI authenticates ordinary source and provider reads with the trusted
workflow token, uses the declared contents-write App token for draft discovery,
release-ID reads during publication, complete Release inventory, and mutations,
and uses a separately declared Administration-read credential only
to prove that immutable Releases are enabled before mutation. The settings
credential must be provisioned in the protected environment before publication;
BCF validates all three credentials mechanically and never substitutes one scope
for another.
Each consuming job downloads the compact reference and cold-resolves the
immutable assets. A hosted consumer is allocated only after the trusted publisher
has completed successfully; it never waits for trusted or local capacity.
`bcf evidence-store retention-plan` accepts a schema-checked
candidate inventory and rederives its repository, run, attempt, artifact,
release, asset, and digest claims from the provider before computing handoff
deletion candidates, leases, and unreachable durable releases.
The plan is non-mutating. Both retention commands require `GITHUB_TOKEN` and
`BCF_EVIDENCE_WRITE_TOKEN`; the latter makes unpublished draft bytes visible for
reachability decisions. After reviewing it, `bcf evidence-store
retention-apply-actions` repeats the complete authentication and cold retrieval,
deletes only the admitted transient artifact IDs, and verifies their absence.
The operation is idempotent and never deletes a durable Release.

The backend is GitHub immutable Releases in a mechanically disjoint
`bcf-evidence-*` namespace. Product release authority ignores that namespace.
There is no NAS fallback. A cache miss may cost time but cannot change an
evidence result. Legacy receipts and Actions-only graph artifacts remain
readable and are not rewritten.

`audit` is the complete machine-readable authority and duplication view. It
includes events and dispatch inputs, jobs and matrices, edges, permissions,
conditions, concurrency, runner mappings, gate invocations and controls,
artifacts, receipt schemas, exact test manifests, Make targets, truth claims,
dependency surfaces, Dependabot rules, and remaining human/provider authority.
Its output is derived from current repository bytes and does not copy facts from
an earlier CI result.

Gate execution deadlines are declared in
`governance/gate-contracts.yml.execution_policy`, with optional per-invocation
overrides. `ci-graph.yml` declares minimum outer headroom. Compilation fails
when a gate-group or gate-shard workflow timeout cannot contain its longest gate
deadline and that headroom; increasing either deadline still requires an
evidence-backed review rather than being an automatic response to a failure.

`diagnose` compiles the graph once and reports typed `runner`, `tool`,
`permission`, `secret`, `event`, and `graph_input` prerequisites with a specific
remediation. Required environment bindings are composed from the canonical job,
command, and component contracts. Generated jobs validate the complete set in
their first step, before checkout or any other work; later steps consume those
validated bindings rather than restating them.

Contract version is distinct from profile strictness. An absent
`profile_contract_version` means `1.0`, so installing newer BCF tooling does not
silently promote an existing consumer. Contract v2 adds declared SOIP,
immutable evidence sessions, typed N/A records, and optional project-selected
CI-authority and runtime contracts. A configured v2 capability is validated
fail-closed; an absent optional capability is reported by `bcf doctor`.

## Required root artifacts

`governance/artifact-manifest.yml` declares `README.md`, `LICENSE`, and
`CHANGELOG.md` as standard required artifacts. They must be regular UTF-8 files:

- README begins with a non-empty H1 project heading.
- LICENSE contains substantive license or copyright text.
- CHANGELOG begins with `# Changelog`, contains exactly one
  `## [Unreleased]`, and uses `## [X.Y.Z] - YYYY-MM-DD` release headings.

Every pull request changes `CHANGELOG.md`. Generated CI checks the diff from
the exact pull-request base SHA. The graph mechanically derives full-history
checkout for every job that consumes this identity and rejects missing or
shallow checkout ownership, preventing a shallow clone from silently bypassing
the policy without requiring adopter-authored workflow steps.

Automation-authored dependency PRs are not exempt. Standard-v3 repositories
may opt into a deterministic trusted producer after configuring a dedicated
contents-write GitHub App and protected environment:

```bash
bcf ci automation adopt github --repo-root . --repository owner/repo \
  --producer dependabot --check
bcf ci automation adopt github --repo-root . --repository owner/repo \
  --producer dependabot --apply
bcf ci automation validate --repo-root .
```

Adoption derives exact allowed paths from `.github/dependabot.yml` and eligible
Git-tracked dependency files under each configured update directory, including
tracked nested projections. Renderer-owned workflow files are mechanically
excluded: native Dependabot cannot update generated workflow bytes because their
canonical action pins must change first and the workflows must then be rendered
and pinned from committed source. An Actions update with no project-owned action
surface fails adoption with that diagnostic. BCF itself therefore enables only
the `pip` updater. Adoption resolves the actor's numeric provider identity and
does not activate write automation on fresh installations. The reconciler ignores
titles, bodies, and commit messages. Producer contract v1.1 registers a typed
version source for every dependency path, reads the exact authenticated base and
head manifest bytes, and writes one fixed entry naming each dependency's previous
and new version. Unsupported formats, unchanged versions, incomplete coverage,
and conflicting manifests fail before write authority. Contract v1.0 remains
readable for compatible existing consumers. The reconciler never approves or
merges.

Repositories with deterministic dependency mirrors may register
`mechanical_projections` on the producer. Each declaration names one admitted
source, exact-copy targets, and specific SHA-256 manifest entries. These are
project-owned customizations preserved by repeated adoption. The trusted
controller derives their bytes from authenticated provider blobs and includes
them in the same compare-and-swap commit; candidate scripts are never run.

For an ordinary Lite or Standard repository, compile the protection proposal
through the existing GitHub adopter. The proposal preserves supported existing
review and status policy, adds the BCF aggregate context when absent, and never
mutates provider state:

```bash
bcf ci adopt github --repo-root . --repository owner/repo --apply
```

Review and merge the resulting `governance/github-protection.yml` normally.
Only an exact clean checkout of that protected-main declaration may then apply
and verify provider state:

```bash
bcf ci-github protection inspect --repository owner/repo --repo-root .
bcf ci-github protection apply --repository owner/repo --repo-root .
```

Apply compares the reviewed proposal's exact provider pre-state before updating
the sole ruleset targeting the declared branch, then re-reads the complete
ruleset through the GET-only inspector. It refuses ambiguous branch targets,
stale proposals, omitted/redacted or unexpected bypass actors, and never
creates a second protection plane. The ordinary projection contains no BCF
self-controller, recovery, or release topology.

BCF self-governance retains its controlled-automation canary prerequisite for
the version-1.0 self-protection contract.

Installation treats these artifacts as application-owned. Missing files are
scaffolded; existing files are never placeholder-rewritten or overwritten. An
existing incompatible artifact makes validated installation fail and the
transaction leaves the repository byte-identical.

## Fresh installation

Initialize Git at the target root and install dependencies:

```bash
git init /path/to/repo
python3 -m pip install https://github.com/mjgolaszewski/bcf-governance/releases/download/v2.3.16/bcf_governance-2.3.16-py3-none-any.whl
```

GitHub Releases is the supported distribution channel for BCF 2.1. Verify the
release and asset digest required by your repository's acquisition policy
before installation.

Bootstrap lite:

```bash
bcf install \
  --target /path/to/repo \
  --profile lite \
  --project-id example \
  --project-name "Example" \
  --product-name "Example" \
  --require-strict-validation
```

Install standard or regulated only with a complete config:

```bash
bcf install \
  --target /path/to/repo \
  --profile standard \
  --profile-config /path/to/standard-gates.yml \
  --semantic-config /path/to/semantic-authority.yml \
  --project-id example \
  --project-name "Example" \
  --candidate-runner-label ubuntu-24.04 \
  --candidate-runner-kind hosted \
  --trusted-runner-label self-hosted \
  --trusted-runner-label example-trusted-control \
  --trusted-runner-kind self-hosted \
  --require-strict-validation
```

Installation uses a checksummed path manifest and a shadow transaction. It
rejects absolute or parent-traversing destinations, duplicate destinations,
symlink destinations and parents, and conflicts with pack-owned paths.
Placeholders are applied only to manifested files being installed. Existing
`.gitignore` bytes are preserved and an idempotent marked BCF block is merged.
Validation failure or interrupted transfer rolls back touched files and modes.

## Existing repository adoption

Use conversion mode for an established application:

```bash
bcf install \
  --target /path/to/repo \
  --adoption-mode existing \
  --profile lite \
  --project-id example \
  --project-name "Example" \
  --require-strict-validation
```

The first phase inventories source roots, architecture, tests, workflows,
runtime, secrets, and release requirements. Keep that first change focused on
governance and gate wiring. Lite remains lite until every standard gate has a
real executable contract and behavioral control; unavailable gates are work
to complete, not standard-profile exceptions.

Preview and apply monotonic promotion:

```bash
bcf profile promote --repo-root . --to standard --contract-version 3.0 \
  --semantic-config /path/to/semantic-authority.yml --check
bcf profile promote --repo-root . --to standard --contract-version 3.0 \
  --semantic-config /path/to/semantic-authority.yml --apply
```

`--config standard-gates.yml` is optional when the canonical gate contracts
already describe the desired profile. Promotion changes profile-derived
policy and local Make aliases transactionally. It preserves installed workflow
bytes, never regenerates phase artifacts, and cannot move to a weaker profile
or contract version. Its validation shadow preserves local Git custody, so
compacted phase-history hashes remain verifiable during `--check` and `--apply`.
Adopt a GitHub topology separately and explicitly with
`bcf ci adopt github`, supplying the reviewed candidate labels, trusted labels,
producer argv, and either `--check` or `--apply`.

The authority controller treats command-line workflow values only as compatibility
pins. It reconstructs numeric repository and workflow IDs, the active path,
trusted workflow bytes, event, run attempt, commit, and tree through the
provider API. A v1 CI-authority document may omit `admission_workflow`; an
activated Standard-v3 topology records it as the canonical admission owner.
Authority v1.1 replaces inline privileged workflow copies with one closed
workflow registry and role references. Its reusable producers are members of
one admission run and exact attempt; a same-SHA success from another run is not
eligible evidence. Existing v1.0 consumers remain readable, but new exact-main
and release commands require v1.1.
The finalizer authenticates its own workflow run before creating a session,
and publication requires that exact successful run and attempt to match the
immutable session and closed bundle inventory. Generated workflows supply the
required controller arguments; operators should not copy run IDs from check
names, display titles, or earlier attempts.

The controller-owned interfaces are `bcf ci-github exact-main
admit|finalize|publish` and `bcf ci-github release
resolve|resolve-publication|authorize|build|verify|collect|inspect|publish`. Before release
authorization, `resolve` selects current exact main, its highest admitted
attempt, the newest finalizer attempt, and both provider artifacts through
authenticated APIs. It emits one immutable input document and only the scalar
coordinates needed to download those exact artifacts. `authorize --inputs`
re-authenticates the document and downloaded bytes. Compatibility callers may
still supply the complete legacy field set, but BCF's own v1.1 workflow does
not. Workflow YAML supplies environment and paths; it does not select provider
state with `jq`, `max_by`, ad hoc API queries, or operator-copied IDs.
After collection, `resolve-publication` selects the newest authenticated
exact-main collector attempt, its exact provider artifact, the current commit
and tree, and the tag derived from the authenticated current-main public-contract
registry. The graph compiler separately resolves the same hash-locked package
version into the generated publisher command, so the installed controller's own
package version is not release authority. The publisher accepts
that projection and a controller-owned release-asset directory; operators do
not supply run, attempt, artifact, digest, subject, tag, or asset-list custody.
Before provider mutation, the controller also requires the wheel and source
archive to encode one canonical distribution/version equal to that graph-owned
tag and requires every certified digest to have an attestation.
BCF's own publisher mechanically mints one repository-scoped GitHub App
installation token inside its trusted no-checkout job because GitHub's workflow
token cannot read repository immutable-release settings. The token receives only
Administration read, Attestations read, and Contents write; the pinned token
action revokes it in its post step. Operators never provision or remove a release
token, and token format or length is not part of the contract.

Workflow custody is compiled, not transcribed. Routine reconciliation owns the
definition-plus-authority commit pair described above. The lower-level compiler
remains available for diagnosis and reviewed recovery of an already committed
definition:

```bash
bcf ci pin-authority \
  --repo-root . \
  --definition-commit "$(git rev-parse HEAD)" \
  --apply
```

The command reads every registered workflow from that exact Git commit, derives
blob OIDs and SHA-256 digests, expands literal matrices, and compiles admission,
producer, and privileged provider job names plus the admission workflow's source-role
map. Partial registry pinning is rejected.
`bcf preflight` recomputes the same model before evidence allocation, so edited
workflow bytes or copied job labels cannot defer a deterministic failure to remote
CI. When an interpreter contract declares `requirements_projection`, the project,
optional, build-system, and gate-specific dependency union has one compiled bootstrap
view. Regenerate it after changing an owner and check it without mutation:

```bash
bcf environment apply --repo-root .
bcf environment check --repo-root .
```

An explicit `interpreter_contract.locked_project` selects a dependency closure
from `pyproject.toml` and `uv.lock`. This mode requires `lockfile: uv.lock`,
`dependency_groups` for PEP 735 groups, `optional_extras` for project optional
extras, the complete PEP 508 `marker_environment`, and `runtime_platform` with
`sysconfig_platform`, `libc_name`, and `libc_version`. Record those values from
the intended interpreter; host defaults are never substituted. A local Python
3.14 selection does not qualify a Python 3.12 CI or image environment.

The compiler follows applicable locked edges and dependency extras, selects one
Python fork, and enforces authored requirements. Unselected groups stay outside
the plan. The supported input is uv lock version 1 revision 5 with public PyPI
registry dependencies; other source kinds, ambiguous nodes, nested markers on
root optional requirements, and lock markers using `extras` or
`dependency_groups` sets fail closed. Existing project and requirement-source
contracts keep their existing grammar.
Unqualified lock configuration and `tool.uv` resolution overrides are rejected;
a valid `tool.uv.required-version` authoring pin is permitted. Existing-interpreter
preflight enforces the same marker, libc, and installed-closure checks as new
environment materialization.

Locked plans consume exact compiled requirements with dependency resolving
disabled. Installed metadata must match the source-derived closure and pass
dependency consistency checks before cache publication. Source and runtime
selection changes invalidate reuse. This mode declares no hand-maintained
requirements projection, so `environment apply` is not its update mechanism:
change the authored project and lock through their owner, then derive the plan.

Preflight requires exact projection bytes and then verifies the selected executable,
Python constraint, virtual-environment identity, and installed distribution versions.
Evidence, mutants, package tests, and release verification are downstream of this
boundary.

The same front door derives required interpreter distributions and version constraints
from the project's declared dependencies, configured optional groups, and explicit
gate-tool additions in `governance/gate-contracts.yml`. It also proves that the selected
executable retains its lexical identity and that a selected virtual environment has a
consistent prefix, `pyvenv.cfg`, and no system-site-package exposure. Missing or wrong
versions of `pytest`, `pip`, or application dependencies are infrastructure failures
before evidence capture; they cannot become successful controls or consume a remote
evidence lane.

For test-suite controls, evidence capture runs the full positive selection once, then
runs only each control's declared pytest oracle nodes in its detached mutant worktree.
The positive baseline must contain those nodes, and the isolated JUnit must show those
same nodes failing. BCF collects a lossless mapping from each raw pytest node to its
JUnit-normalized identity once per applicable gate, verifies that mapping against the
governed exact-node manifest, and reuses it for every isolated control. Missing or
ambiguous mappings fail closed; BCF never guesses a filesystem path from a JUnit
classname. Diagnostic controls continue to execute the canonical gate command.

### Optional trusted-controller operation

Ordinary adopters use hosted candidate execution and do not need persistent
trusted controllers. A repository opts into controller management only when its
own assurance model needs a no-checkout trusted control plane. The canonical
installer/adopter then projects the typed controller-transition extension and
its declared runner inventory; BCF's self-only release, recovery, protection,
and repository authorities are not installed with it.

A routine trusted-runtime change uses one protected implementation PR. After
merge, the provider-backed transition derives the exact controller source and
artifact, installs and probes it independently on every required trusted runner,
atomically activates the authenticated transition, and requests fresh scoped
certification. Operators do not create target, confirmation, normalization, or
pin-recording commits, and they do not copy artifact IDs, digests, run IDs, or
runner results. Interrupted stages resume only from their exact authenticated
transition state; a competing, partial, stale, or replayed transition fails
closed. A separate trust-policy change remains an ordinary reviewed policy PR.

The isolated authority canary uses `bcf ci-github canary admit|observe`. Its observer
authenticates one exact run attempt and complete job inventory, then publishes through
the separate `bcf/authority-canary` context. It never borrows a producer from another
same-SHA run. The owner dispatches the workflow on `main` with the closed `scenario`
choice: `success` makes both hosted producers pass, while `producer-b-failure` gives
producer B a deterministic nonzero exit. Rerunning the latter retains the scenario and
therefore proves that attempt 2 fails with higher authority than attempt 1. The observer
uses `always()` and starts only after both hosted producers terminate; it does not occupy
a trusted runner while candidate work is running.

Privileged release artifacts have one decoder. It authenticates the owning role and
workflow attempt first, then requires an exact numeric artifact ID, safe name, provider
SHA-256, repository identity, default branch, and current-main commit. Authorization
accepts only the newest exact-main certification artifact. The builder shares the
authorizer's release run and attempt; the verifier and collector independently recheck
the build artifact; publication accepts only the provider-authenticated collector
receipt whose asset digests match the bytes being published. Caller-supplied IDs and
digests are lookup keys, not authority.
The authorizer also hashes the downloaded controller wheel and requires it to match the
controller identity used by the release receipt.
For cross-workflow handoffs, YAML supplies the authenticated run, attempt, and exact
artifact name; the controller requires one matching provider artifact and records its
numeric ID and provider digest.

The release-byte inventory is closed: one wheel, one source archive, and one
`SHA256SUMS`. The verifier parses the checksum file and independently recomputes both
archive digests; hashing the checksum file alone is insufficient.
Authorization also reads the dependency lock and wheelhouse manifest through the
authenticated exact-main Git API and records each blob OID and SHA-256. The builder and
verifier reject local copies whose bytes differ. `release runtime` owns the disposable
offline environments without a provider token, installs the hash-closed dependency set
with `--no-index` and `--require-hashes`, tests the wheel and extracted sdist, runs strict
Twine validation, and binds every raw stdout, stderr, and JUnit file. A separate
`release verify-evidence` command authenticates provider state without executing package
code. `--release-artifact-dir` and `--runtime-evidence-dir` make the controller derive
both exact inventories; workflow shell does not maintain parallel file lists. The
compatibility `release verify` command remains available, but BCF's governed topology
requires the split operations. The trusted collector recomputes the bindings; a
candidate-authored pass label is not authority.

BCF retains the additive `finalize-callback` and `publish-callback` controller
operations for event-driven fan-in. The finalizer always emits one immutable
callback envelope: a pending envelope contains no candidate artifact, while a
terminal envelope binds the closed bundle-manifest digest. The publisher
authenticates the exact triggering finalizer run and treats pending as a clean
no-op; only a verified terminal envelope reaches status publication. Existing
`finalize` and `publish` callers remain supported. Human-readable workflow and
job names are presentation only and never participate in authority decisions.

The self-adoption reference topology is generated as three short workflows:
exact-main admission, authenticated producer reconstruction, and verified
status publication. Each has a purpose-oriented job display name, a five-minute
ceiling, no checkout, and no polling or sleeping. Installation leaves every job
guarded by the repository variable `BCF_CI_AUTHORITY_ENABLED`; an absent or
non-`true` value skips the job before runner allocation. Activation is a later
transaction because numeric workflow IDs and trusted default-main workflow
bytes cannot be pinned before the structural workflows merge. Existing
producer workflows remain the code-execution owners and continue on fresh
hosted VMs; the trusted callbacks execute only the preinstalled exact-main
controller on the persistent control-plane runners.

All GitHub-owned actions emitted by BCF are resolved through one immutable pin
registry. Generated workflows therefore use exact commit identities rather
than moving major tags. Consumer-owned workflows are preserved until explicit
adoption, and action release updates remain reviewed governance changes.

Standard-v3 N/A records live under `governance/capability-na/`. Each record
names the exact capability, gate, or semantic family; repository scope;
rationale and supporting evidence; approving role; subject commit; review
time; and either an expiry or deterministic re-review trigger. The subject
commit must be an ancestor of the current committed tree. An active trigger or
expired record blocks readiness. Regulated requirements cannot be bypassed by
N/A, and CI authority cannot be marked N/A when CI evidence supports a release
claim.

## Installed framework independence

After installation, ordinary validation and CI use the adopter's pinned local
runtime and `governance/bcf-runtime-lock.json`. They require no BCF repository
access, BCF token, release download, provider setting lookup or live supplier
availability. Source repository and release identifiers in the lock are recorded
provenance, not instructions to contact that repository. Credentials needed for
the adopter's own CI resources remain scoped to that adopter.

The installed architecture owner derives source-component membership locally,
checks the exact runtime inventory, rejects unexplained runtime members and
candidate-only state, and checks current source and lock identity again before
returning. Its result establishes installed integrity under the adopting
repository's review and pinning boundary. It does not claim fresh provider
authentication or grant release/publication authority. Do not invoke installer
or upgrade custody APIs from recurring adopter validation or bootstrap helpers.

For a local capture before tests, use the installed runtime directly:

```python
from pathlib import Path
from scripts._bcf_runtime._version import __version__
from scripts._bcf_runtime.governance_install.release_custody import capture_installed_runtime

root = Path.cwd()
capture = capture_installed_runtime(
    root, expected_version=__version__,
    schema_path=root / "schemas/bcf-runtime-lock.schema.json",
)
```

This API checks and captures the installed byte inventory without release assets
or credentials. Its provenance fields repeat reviewed installation pins; they
do not claim a new supplier authentication.

Installation and an explicitly requested upgrade acquire and authenticate a
chosen release separately. Retain all runtime inputs needed by CI in the adopter
repository or its own artifact store so a clean CI environment can reconstruct
the pinned installation without fetching BCF again. Ordinary CI must not use a
cache miss as permission to contact the BCF repository.

### Complete architecture scope for installed framework tooling

Keep the complete product source census, including application entrypoints and
adopter-owned CI tools. An installed framework CLI such as
`scripts/governance_truth.py` is framework infrastructure, not an application
bounded context. Its layer/context may be supplied by an exact source component
using `context_authority: {kind: maintained_native_context_contract, version: '1.0',
selector: installed_bcf_runtime}`, `layer: tooling`, and `context: _bcf_runtime`.
This selector requires runtime 2.3.13 or later; older runtimes refuse it.
This closed contract accepts only independently established managed members
joined to the exact local runtime lock (or isolated candidate qualification).
It cannot classify consumer-owned code, choose another concern, override a
conflicting inference, omit source, or waive any behavioral architecture rule.
All original source members and raw observations remain in the result.

Native gates reuse only the parsed policy within one test body. Every access
still reads stable current bytes and checks their admitted digest; returned
mappings are independent copies. The native fixture reauthenticates complete
source/ownership at teardown and discards the parsed mapping before another test.

### Registered commands that always reject authority requests

Retain actual model registrations and command dispatch in the operation census,
including legacy commands that reject. A model-callable command remains
`semantic_kind: command`, with its exact mutation dispatch port and truthful
mutation classification; rejection does not turn it into a query or hide it.
`authority_conferral` describes the reachable entrypoint, not its name. An entry
that rejects before access, receipt reservation and vendor effects does not
confer authority. That assertion requires the actual dispatch/rejection contract
and causal controls; merely declaring a mediator port is insufficient evidence.
The independent trusted executor is a separate `execution` operation with
`model_callable: false` and its actual policy/authority and mutation ports.
The proposal/read surface remains independent and read-only.

### Runtime security qualification

The maintained source security gate includes Bandit medium/high checks over the
canonical package and generated runtime, in addition to shell-policy checks.
Evidence XML readers reject DTDs, entities and external references through
`defusedxml`; the dependency is part of the closed release wheelhouse and normal
installed governance requirements. Custom duplicate-rejecting YAML readers use
their explicit `SafeLoader` subclasses and retain safe-tag and ambiguity checks.
One precise `B108` disposition applies to the fixed host execution-fence path:
it is a shared coordination inode, opened with exclusive creation/no-follow and
checked for owner, regular-file type, link count and unchanged inode. It is not
a blanket runtime exclusion or an allowance for unsafe temporary output files.

## Upgrade and rescaffold

Normal upgrade refreshes pack-owned runtime and schemas and creates required root
artifacts only when absent:

```bash
gh release download v2.3.16 --repo mjgolaszewski/bcf-governance --dir /tmp/bcf-v2.3.16
GITHUB_TOKEN="$GITHUB_TOKEN" bcf install --target . --upgrade \
  --release-assets /tmp/bcf-v2.3.16 --require-strict-validation
```

The exact release assets and GET-only provider inspection bind the executing BCF
version, immutable tag/release, asset digests and attestations, installed runtime
bytes, and `governance/bcf-runtime-lock.json` in one atomic transaction. Existing
release custody cannot be silently retained by an upgrade without those inputs.

Local all-planned release execution derives each producer environment from the
canonical CI graph and resolves only the checkout workspace binding. Unavailable
provider expressions remain unresolved and fail closed before producer execution.

Upgrade preserves the repository's profile, gate contracts, evidence policy,
CI graph, registered extensions, and all workflow bytes. It does not run a
contract or evidence migration implicitly. A conflicting `--profile` or `--profile-contract-version`
fails with direction to use explicit promotion. Use `--reset-options` only
when intentionally rebuilding profile-derived non-workflow surfaces; it still
does not change the contract version.

Legacy profile or authority contracts are readable only by the isolated
migration path. Review every blocker together before applying it:

```bash
bcf migrate-contract --repo-root . --check --format json
bcf migrate-contract --repo-root . --apply --format json
```

Migration fails closed when the current graph, authority pins, or gate controls
cannot support the active v3 contract. It never invents project-specific graph
or authority values. Evidence-integrity migration remains a separate explicit
`bcf migrate-evidence` operation; original values and hashes remain in its
non-authoritative report.

`--force-rescaffold` is destructive and confirmation-gated. Use it only after
reviewing cleanup and history retention. BCF has no `--force` escape hatch.

## Gate contracts and CI

`governance/gate-contracts.yml` is canonical. Each required gate declares:

- argv only, a repo-relative cwd, non-secret environment, and required
  environment/secret names;
- evidence kind, thresholds, outputs, and environment assertions;
- one or more contained negative mutations and typed failure oracles.

Tracked scripts express complex commands. Make targets are developer aliases,
not evidence. Generated CI contains a static matrix with exactly the profile's
required gates, captures one bundle per gate, and passes those bundles to the
final truthfulness job. Dynamic or unresolvable mandatory execution fails
closed.

Required test lanes default to at least one collected and executed test and no
skips. Security-critical finding proofs bind to executable node IDs and
negative controls that make those nodes fail. A file path alone is not
regression evidence.

Before opening a pull request, reproduce its exact base and event context:

```bash
bcf ci local-pr --repo-root . --remote origin
```

The helper resolves and fetches the remote default branch, validates ancestry,
and mechanically runs the canonical preflight with its own selected interpreter
and the real base SHA. No extra command is required. Advanced callers may append
an exact argv after `--`; that explicit command receives the same authenticated
PR environment. This makes PR-only changelog and base-diff behavior fail locally
instead of first appearing in remote CI.

### Semantic-intent submission and proof composition

Use `bcf ci submit --repo-root . --intent pr` for governed in-progress changes,
then use the same command with `--intent workitem` when the canonical lifecycle
derives one authored-complete bounded target, or `--intent closure` after phase
completion. The command derives the active bounded target, exact base, commit and tree,
then owns the complete order from deterministic preflight through controller
compatibility, evidence planning, certification-shape verification, post-merge
truth projection, finalizer scope, publication boundary, and successor
eligibility. It rechecks unchanged custody immediately before pushing the exact
proved commit. The caller supplies semantic intent, not a sequence of validators.

Profile v3 plans by claim and execution group. Authenticated prior receipts retain
their original bytes and provider custody; the candidate and main planners
independently recompute dependency closure, qualification, control applicability,
subject scope, and authority bindings. Applicable groups are reused, invalidated
groups execute once, and ambiguous or incomplete mappings fall back to canonical
execution. A valid grouped receipt proves only its declared claims, so an
unrelated claim cannot be laundered through a green group. Structural preflight
observations can stop work early but never satisfy behavioral evidence.

When one behavioral producer requires another producer's current-session result,
declare that relationship as `depends_on` on its execution group. BCF validates a
closed acyclic group graph, schedules the complete dependency component on one
shard, and executes it in deterministic topological order. Reusable evidence for
a prerequisite is deliberately invalidated when its dependent must execute; an
unknown, preflight-only, cyclic, or cross-shard dependency fails closed.

## Lifecycle and evidence

Phase logs author work completion and requirement declarations. They never
author terminal truth:

1. `completed` means implementation is reported ready for verification.
2. `verified` is computed from all current direct evidence, including balanced
   finding resolution.
3. `closed` is computed from verification, current reconciliation, and no
   profile-blocking finding on the same tree.

Capture and evaluate locally:

```bash
bcf evidence run --gate test --output .artifacts/bcf/test
bcf truth --evidence-dir .artifacts/bcf --format json
# Local outputs are non-authoritative; retain them by SHA-256 as CI artifacts.
```

Truth defaults to closure evaluation: an incomplete phase or hotfix fails and
cannot produce a release receipt. Protected pull-request CI may use
`--evaluation-mode pr` to compute merge eligibility from applicable claim evidence while
the phase train remains in progress. That mode preserves the lifecycle as
planned or completed rather than closed, and release-receipt output is
mechanically prohibited.

Positive and negative runs occur in separate pristine detached worktrees. BCF
rejects dirty callers, non-ignored untracked influence, unsafe tracked
symlinks, out-of-tree paths, tracked-file mutation, and undeclared outputs.
Receipts contain raw stdout/stderr and declared outputs with hashes; their
reported result is not trusted. Truth recomputes observations, test counts,
node IDs, environment assertions, artifact hashes, and behavioral oracles.

Receipt v3 evidence is applicable when its complete claim dependency manifest,
qualification, freshness, environment, and trust inputs still match. Commit SHA
remains provenance but does not invalidate unrelated claims by itself. Whole-tree
claims remain exact-tree. Receipt v2 and session v1 evidence stays readable only
for its exact original subject and is never inferred into cross-commit evidence.

Prior evidence is never discovered implicitly. To offer a closed bundle to the
planner, pass both `--prior-evidence-dir PATH` and
`--prior-evidence-digest SHA256` to `bcf preflight`. The digest is the SHA-256 of
canonical JSON for the sorted list of `[relative_path, file_sha256]` pairs for
every regular, non-symlink file below `PATH`. The digest must arrive through an
independent trusted channel. Omitting both options executes the required claims;
supplying only one option, a symlink root, a digest mismatch, malformed receipt,
or receipt whose schema, invocation, artifacts, or raw observations do not
validate fails closed. Authenticated receipts that are merely stale or whose
dependencies changed are admitted only so the planner can mark their claims
invalidated and schedule their producers.

Profile-v3 `release-check` first runs the cheap preflight and allocates one
private immutable evidence session. All positive gates bind receipts to that
same manifest and execute once. Generated CI transports that manifest and
names lane and terminal artifacts with the exact provider run and attempt;
truth rejects mixed sessions, attempts, commits, trees, profiles, producers,
or inventories. Profile-v1 truth continues accepting schema-2 receipts without
a session manifest. Local automation that runs inside a provider process must
declare its local identity explicitly with `--local-producer-id`; the immutable
session then governs receipt producer binding instead of ambient provider
environment variables.

An existing repository keeps its consumer-owned `Makefile` byte-for-byte and
runs `make -f Makefile.fragment release-check`; no recipe merge or manual
forward-port is required. A repository may expose the shorter developer alias
by including the generated fragment as one exact source with `include`,
`-include`, or `sinclude`. BCF resolves the generated owner mechanically and
rejects missing, duplicate, multi-source, variable, wildcard, or mixed ownership.

Dependent evidence producers select the session mechanically:

```bash
bcf evidence select-session --session-root .artifacts/bcf/sessions # non-authoritative until captured
```

Only direct children named `<session-id>/evidence-session.json` are candidates.
Exactly one validated canonical root manifest is required. Receipt-local copies
deeper in the selected session remain immutable evidence and do not create a
second session candidate. Missing, multiple, symlinked, malformed, unreadable,
misnamed, or permission-unsafe root manifests fail before a gate starts.

When a gate declares a required environment input at the canonical
`.artifacts/bcf/sessions` namespace (non-authoritative until captured), capture
binds that input to the exact validated session. This applies to external local
sessions and downloaded CI sessions. Other workspace inputs stay unchanged;
dependent gates never discover older repository sessions as a fallback.

Truth admits receipts before grouping them by gate or selecting claim evidence.
Within one exact subject and session, both `evidence_id` and each execution slot
must be unique. An execution slot is the gate, declared producer, workflow job,
run, attempt, and canonical matrix or partition. A collision invalidates every
member with a stable duplicate-identity diagnostic; a filename, directory,
timestamp, reported result, artifact list, or observation cannot distinguish a
copy. Distinct gates, producers, jobs, matrices, and partitions remain valid.

## Findings and provenance

The canonical finding registry accounts for every discovered issue, including
issues fixed during the review that found them. Finding totals and disposition
counts are derived; nineteen found and remediated means total nineteen, open
zero—not zero findings.

Actors are typed as human, model, service, or workflow. Producer, reviewer,
remediator, and verifier roles remain visible. Standard warns on same-actor
verification. Regulated requires detached DSSE/Ed25519 attestation and an
independent verifier for Critical/High findings.

## Cleanup

Cleanup is a dry run unless `--apply` is supplied:

```bash
bcf cleanup --repo-root .
bcf cleanup --repo-root . --apply
```

It can move audit evidence into `audits/`, rewrite exact references, and compact
completed phase artifacts into exact Git-history custody. A current closed truth
report adds its mechanically derived verification snapshot; without one, the
history row records authored completion only. Archive retention remains
fail-closed and requires the report plus its durable CI/release reference.
Product intent, architecture/security docs, runbooks, and semantic compaction
remain owner-reviewed work. Non-interactive apply requires `--yes`.

An `audit` package inside a declared product source or test root is not a cleanup
source. Cleanup recognizes only its fixed legacy evidence locations; it neither
moves nor rewrites first-party audit-domain code.

```bash
bcf cleanup --repo-root . --phase-retention-mode --apply
bcf cleanup --repo-root . --phase-retention-mode archive \
  --truth-report .artifacts/bcf/truth.json --apply # non-authoritative path; verify sha256 against retained CI
```

`--remove-governance-pack` is currently a fail-closed decommission request. The
installed-runtime lock establishes exact byte custody for upgrade, not deletion
authority. Until a separate authenticated deletion-authority contract exists,
the command returns `reject_deletion_authority_absent` without mutation. Path
names, installer transaction scopes, pack membership, and operator confirmation
cannot substitute for that authority.

Evidence-session retention is a separate exact-root operation:

```bash
bcf ci-cleanup --repo-root . --prune-evidence-sessions
bcf ci-cleanup --repo-root . --prune-evidence-sessions --apply --yes
```

The dry run reads `session_retention_hours` from the artifact manifest and
considers only valid non-authoritative local sessions below the ignored `.artifacts/bcf/sessions`
root. Apply reloads each immutable manifest and revalidates its inode, device,
session ID, and digest immediately before deleting that exact session. It never
clears the general artifact root.

## Supporting commands

The maintained read-contract candidate adds optional `allowed_read_ports` to
application operations. Existing registries can omit it. A nonempty list requires
`authoritative_read: true`; read ports must be reachable and cannot also appear
as mutation, authority, or non-authoritative output ports. Source-resolved read
bodies remain subject to effect traversal, and known writes, authority effects,
and unsupported receiver aliases remain errors. Changing nonempty read-port
declarations requires the existing exact-base `effect_changed` migration.
Older SDKs reject the new field, so adopt it only with a qualified supporting
maintenance release. This candidate does not resolve returned-model dispatch;
Protocol annotations and read declarations do not prove projection purity.

- `bcf validate`: schema and cross-file semantics.
- `bcf semantic-ownership scan`: source-first evaluation of adopted semantic
  families, application operations, and representation provenance. The legacy
  invocation without `scan` remains accepted.
- `bcf semantic-ownership scaffold --output PATH`: write a non-authoritative
  adoption candidate with unresolved classifications.
- `bcf semantic-ownership adopt --config PATH --check|--apply`: validate or
  transactionally install a complete semantic configuration.
- `bcf semantic-ownership lock --check|--apply`: verify or derive contract,
  source, recipe, and projection digests mechanically.
- `bcf semantic-ownership deconstruct-registry --check|--apply`: preview or
  transactionally split a clean Git-tracked flat representation registry into
  explicit local source documents. Review the reported paths, run
  `bcf semantic-ownership lock --apply`, and commit the sources with the
  resulting lock before qualification.
- `bcf ci local-pr`: exact local pull-request context and preflight.
- `bcf ci submit`: derive the exact repository, bounded target, commit, and tree;
  execute the complete prospective train in canonical order; recheck immutable
  custody; and push only the exact proved commit. Agents supply semantic intent,
  not an ordered validation recipe.
- `bcf ci adopt github`: transactional GitHub reference-topology adoption.
- `bcf truth`: evidence-derived lifecycle and release state.
- `bcf doctor`: configuration and wiring diagnostics.
- `bcf exposure-scan`: local-path and private-infrastructure scanning.
- `bcf scaffold`: phase and hotfix artifact generation.
- `bcf migrate-evidence`: preview/apply 0.5 state migration.
- `bcf migrate-contract`: preview/apply isolated legacy contract migration.
- `bcf ci-cleanup`: dry-run cleanup of exact-label CI resources only.
- `bcf publish-audit --history`: opt-in redacted scan of reachable Git history.

Standard-v3 repositories use `declared_families_blocking`: every declared
representation must name one discovered owner and causal construction path.
Regulated repositories may select `repository_wide_blocking`, which additionally
requires every discovered type in the authoritative Python roots to be
registered. The report is structural evidence about representation ownership;
it does not prove arbitrary business correctness.

Set `source_authority.python_import_roots` in
`governance/canonical-representations.yml` to the directories Python treats as
import roots. Flat packages use `['.']`; a package imported as `racecar.*` from
`backend/src/racecar` uses `[backend/src]`. Multiple roots must be disjoint and
must not expose the same module name. BCF rejects missing, symlinked,
overlapping, or ambiguous roots before ownership evaluation. Omitting the field
retains the 1.1.0 compatibility behavior of repository root, so existing flat
consumers do not require a migration.

The canonical representation registry may stay flat or declare
`representation_sources` as an ordered list of explicit local files under
`governance/canonical-representations/`. Each source declares its own path and
family; its records remain subject to the same schema, owner, migration and
native scan rules. Sources cannot include other sources, resolve remote paths,
or hide undeclared files. The root and each source retain the existing registry
context cap; the closed source list is limited to 512 files and 8 MiB total.
The semantic lock binds the exact root and every source byte digest. A flat
registry keeps its previous lock digest and needs no migration.

Python operation-effect analysis resolves a direct `self.method()` call to the
exact method in its declaring lexical class before walking effects. Receiver
rebinding, receiver or bound-method aliases, inheritance-sensitive dispatch,
`super()`, decorators, metaclasses, dynamic attribute lookup, method replacement,
and reflective dispatch fail closed. Calls through component fields, such as
`self.store.save()`, are admitted only when the operation declares the exact
component boundary as a permitted port. Declarations cannot turn an ambiguous
same-instance helper into an exact source identity.

Fresh Standard-v3 graphs set `policy.hosted_orchestration: run_and_done`.
Hosted jobs begin only when their GitHub dependency or event is ready, execute
bounded candidate work, and exit. The compiler rejects sleep, polling, watch,
shell-wait, and local-runner lease commands on hosted resources. Put trusted
one-shot control work on an explicitly mapped trusted resource; never create a
hosted supervisor for local capacity.

Repositories with TypeScript can replace the registry's typed
`not_applicable_until_declared_by_consumer` value with a compiler contract that
declares the Node command, tsconfig, package lock, source roots, and browser
contract roots. BCF uses only tracked source and the already-installed
lock-matching `typescript` package. Missing tools, configuration diagnostics, or
version drift are infrastructure failures; the analyzer never downloads a
compiler or falls back to Docker.

Scanning, locking, and adoption share the same Python and TypeScript
inventory. Compiler projects declared by operation populations participate even
when the registry has no TypeScript engine. Export aliases resolve to their
declarations; imported helpers and methods contribute their actual calls and
effects. State writes, filesystem, browser, network, and authority effects must
fit the operation contract. Unresolved calls fail closed, and a declared port
must be valid and reachable from the operation.

Install each project's locked dependencies before semantic adoption. Adoption
copies its installed dependency tree into a disposable shadow, preserving only
links within that tree. Missing dependencies, escaping links, compiler drift,
or concurrent dependency changes reject the transaction. Adoption runs no
installation scripts or network operations and promotes only managed governance
files. TypeScript source and compiler configuration/lockfile inputs enter the
semantic lock. Python-only lock behavior is preserved. Empty projections use
`projection_outputs: []` under schema 1.0; `null` remains invalid. A lock candidate
is decoded, compared, and schema-validated before atomic replacement.
Adopted semantic inventories use deterministic one-row flow compaction for each
top-level list item; BCF decodes and compares the candidate to the complete input
before promotion, so formatting cannot justify raising a hard context budget or
dropping an assurance proposition.

### Optional private candidate runners

Existing graphs keep their literal hosted runner. To opt in, add a closed
`routing` policy to a candidate resource with `kind: private_local_candidate`,
the provider-derived `repository_id`, dedicated `local_runner` labels,
`allowed_refs`, and explicit `local_cases`. Keep `trust: candidate`, `hosted: true`,
and the existing literal hosted `runner`; hosted execution restrictions still
apply to every routed job. Obtain the repository identity from the authenticated
provider response when generating the policy. Do not accept it as a workflow
input or derive trust from a caller-supplied flag.

The supported cases are `same_repository_pull_request`, `protected_push`,
`protected_schedule`, and `protected_dispatch`. Every local case requires a
private repository with the bound identity. PR routing additionally requires
both head and base repository identities to match and is enabled only when the
PR case is listed. Push, schedule, and dispatch require an explicitly allowed
branch ref that GitHub reports as protected. Reusable workflows use the caller's
native GitHub context. Public, fork, foreign, missing, and unsupported contexts
select the hosted fallback.

The compiler emits one `runs-on` expression on each existing job before
allocation. Job identities, dependency fan-in, and required checks remain intact.
`bcf ci graph audit` shows both execution alternatives and eligibility rules.
Candidate labels must remain distinct from controller selections. Generated
routing does not prevent arbitrary workflow replacement or provider-side runner
mislabeling; operators must maintain those boundaries separately. GitHub defines
the available [contexts](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)
and [reusable workflow context](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations).

CI-owned Docker resources use the exact
`io.bcf-governance.ci-run=<run-id>` label. BCF never infers ownership from names
or performs global Docker/build-cache pruning; it revalidates the exact ID and
label immediately before deletion and removes container anonymous volumes.


### Preserving an existing split CI graph

An existing split workflow topology may keep its original paths, triggers, jobs,
and security hooks while adding declared governance evidence and terminal-truth
jobs inside an existing workflow. Change the canonical graph and registered
extensions, then use native reconciliation as the workflow and authority writer.

The following graph fields are opt-in compatibility projections. Existing
renderer defaults remain unchanged.

- A command with `render_mode: shell-body` must declare exactly
  `argv: [bash, -c, BODY]`. The renderer emits BODY without its usual strict-argv
  prefix. The existing provider-expression hoisting and interpreter-source-sink
  refusal still apply. This does not accept arbitrary workflow objects.
- An action component may declare `source_pin` only from the maintained closed
  per-action immutable registry. Omission keeps the default framework pin.
  `setup-uv` is a supported registered action.
- An action or command component may request `condition_style: bare` only with
  `always`, `failure`, or `cancelled`. Otherwise condition rendering is unchanged.
- An empty `workflow_call` event may declare `empty_configuration: 'null'`.
  No other event configuration may accompany this projection.
- A reusable-workflow caller may request `omit_name: true` to retain a uses-only
  caller declaration. Other executor kinds cannot omit their names.
- Exactly one `exact-main` workflow retains the push authority. Additional push
  workflows require `role: push-consumer` and may use only push/manual events.
  These workflows and transitive reusable callees must be candidate/read-only,
  cannot execute authority or terminal-truth operations, produce control or
  terminal artifacts, install controllers, or mint credentials. Put the declared
  governance/truth owners in the exact-main workflow. Existing gate ownership,
  evidence fan-in, authority policy, and failed-preflight checks still apply.

After maintained tooling or schema changes, run the native pack-manifest builder
and its check mode before packaging. This projects tooling and schemas into both
standalone and packaged templates. Qualify an installed adopter from those actual
artifacts; source-only renderer checks do not prove installed compatibility.


### Authored scan outcomes and verified environment names

A command component may opt into `continue_on_error: true` to retain native
GitHub step outcome semantics while publishing scan reports. It must have a
step ID and name a later `failure_guard` component in the same job. The guard is
a noncontinued command that exits 1 and checks that exact step outcome. This
projection is unavailable to declared governance, authority, receipt and truth
execution. Existing scheduled mutation summary checks remain separate authored
commands; an infrastructure-summary policy is not replaced with unconditional
failure. A false flag is literal false; omission preserves the old default.

For original literal conditions, `condition_style: named` emits the value of an
already declared `conditions` entry without expression delimiters. It does not
accept inline expressions. The closed grammar includes literal repository-local
`hashFiles('path-or-glob') == ''` and `!= ''`, status functions and existing simple
comparisons. Absolute/traversing paths, dynamic function arguments and arbitrary
functions are rejected. Referenced step outcomes/outputs must belong to earlier
steps in the same job. Shell-body commands preserve their authored environment
without an unused automatic BCF_PYTHON variable; ordinary argv rendering keeps
its prior environment and strict prefix.

A candidate job may use `protected_environment_from: {job: verifier, output: environment}`
to emit `environment: {name: '${{ needs.verifier.outputs.environment }}'}`. The
verifier must be a direct successful dependency with a declared output from an
unskipped, noncontinued command step. Both jobs remain candidate/read-only; a
static protected environment cannot be combined with this binding. This is a
closed output reference, not an arbitrary environment expression or a claim of
remote environment existence. Preserve and qualify the actual verifier command,
its existing metadata-only authorization and fail-closed behavior.

Apply these maintained changes to a fresh clone of the accepted source candidate,
then use the same native pack projection/check owner to regenerate both runtime
mirrors, all schema copies and pack manifests. Re-run the original graph/authority
and pack controls, new outcome/environment refusals, and the unchanged adopter
workflow contract suite before private artifact and installed-adopter acceptance.

Deferred command guards accept only their exact outcome comparison, optionally prefixed by always(), or the original nightly/weekly mutation missing-summary comparison with its matching literal summary path. Arbitrary masking conjunctions and reserved condition-name shadowing are refused. Guard styles must preserve the declared expression.

For an explicit job requiring the repository's original cleanup ordering, opt in
to `required_environment_position: after-repo-preparation`. The first three
components must be unconditional credential-free checkout in the repository
root, exact `bash scripts/tools/ci_cleanup.sh start`, then exact
`mkdir -p .artifacts/tmp` (a non-authoritative scratch directory); no inherited
generated checkout/components or consumed artifacts are allowed. Validation remains
before every subsequent work component.
Without this declaration the existing environment-first default is unchanged.
For the BDMCP adopter retain all artifact declarations and upload component
retentions at 14 days or less, including framework and governance evidence.
Use declared gate_shard/canonical capture and terminal_truth ownership for
explicit cleanup envelopes; preserve gate-once, fan-in and terminal truth rules.

The preparation checkout permits only `persist-credentials: false`, optional
`ref: '${{ github.sha }}'`, and optional integer `fetch-depth: 0`. Explicit
repository, token, SSH, submodule, path or other checkout inputs are refused.

To preserve an original singleton scalar YAML dependency, declare job
`needs_style: singleton-scalar` with exactly one `needs` array member. The graph
keeps its typed array; rendering emits the single scalar. Zero or multiple needs
are refused for this opt-in. Absent this field, existing list rendering remains.

A reusable workflow caller may preserve an original uses-only YAML shape with
`permissions_style: inherit-workflow`. Native permission derivation still stores
the exact callee bound in the graph. The opt-in is accepted only for a reusable
caller whose derived bound exactly equals its containing workflow permissions;
only the redundant YAML job permissions are omitted. A wider or narrower bound
is refused rather than silently granting inherited permissions. Existing callers
without this declaration retain explicit permission rendering. Combine with
`omit_name: true` only when the original caller contract requires uses-only.

For a read-only caller whose original workflow requires a wider read permission
map, `permissions_style: inherit-callee-bound` is a separate opt-in. The caller
must cover the nonempty native derived read-only bound; the called workflow
must explicitly declare exactly that bound and contain only direct jobs whose
permission map is empty (inherits the explicit callee map) or exactly that bound.
Writes, implicit/empty callee bounds, nested reuse and different job bounds are
refused. Strict `inherit-workflow` equality and default rendering stay unchanged.
The graph keeps the derived execution bound and the containing workflow keeps
its declared caller permissions. This reflects GitHub's supported downgrade-only
reusable workflow permission semantics, not an authority bypass.
Reference: https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations

### Frozen typed tool registration populations

Application-operation schema `1.1` adds the opt-in
`python_typed_registrations` population adapter. Existing schema `1.0` adapters
retain their behavior; using the new adapter under `1.0` refuses.

```yaml
schema_version: '1.1'
# The remaining registry document, operations and migrations are required.
populations:
  - id: query_tools
    adapter: python_typed_registrations
    source: scripts/interfaces/mcp_shared/registrars/query_tools.py
    symbol: _QUERY_TOOL_REGISTRATIONS
    public_only: true
```

The table must be a nonempty literal sequence of keyword-only frozen dataclass
instances. Each literal name binds a concrete source factory, a direct
`Spec.register(server, context)` forwarding method and an actual lexical handler
registered through `server.tool(name=spec.name)`. Its single mediator `ask` or
`send` call must use that same spec's query or command factory and current
context. The owning registration loop must visit that exact table once.

Each discovered entrypoint includes its lexical handler and exact table/name
binding; two instances sharing a handler remain distinct operations. Effects
follow the bound concrete factory and existing source call graph. Queries must
declare query/read semantics and commands command/mutation semantics; real
effect ports remain required and reachable. This adapter supplies no authority
or confirmation waiver. Unknown forms, mutable or inherited specs, duplicate
names, dynamic metadata, aliases, instance substitutions and changed source
inventories refuse. DTO exports cannot substitute for these executable paths.


### Executable Python initializer ownership

BCF 2.3.13 inventories import-time construction separately from callable bodies.
`path.py::<module>.NAME` identifies a module assignment;
`path.py::Class.<class>.NAME` identifies a class-body assignment. Definition
defaults and decorators belong to their enclosing initializer, not to invocation.
Authorize an actual initializer only after reviewing its construction authority;
authorizing one assignment does not authorize another assignment in the module.
Imported constructor aliases resolve through the declared Python roots. Computed
dispatch and unsupported rebound constructor imports fail closed. This coverage
extension may reveal previously unobserved product violations; it does not migrate
or authorize them automatically.

Source-proven plain PEP 695 and standard `typing.Generic` constructors retain the underlying constructor
identity and exact-site authorization. Custom subscription hooks and opaque class
decorators remain unresolved. Creating a lambda evaluates its defaults in the
enclosing initializer; its body is inventoried separately at
`<initializer>.<lambda@line.column>`. Immediate computed invocation and unknown
callable parameters remain unresolved. Package/direct-script fallback imports
must identify the same source sibling; a competing declared module is refused.

### Thin transport call boundaries

The native router gate preserves configured module branch/loop limits and checks
actual source definitions. Inward calls must reach discovered application/use-case
or port definitions. Real inward delegation retains the established structural scope; helper traversal still rejects direct business effects. Standalone technical helpers require a bounded source proof. Bounded
HTTP response/cookie operations, protocol error/model translation and logging
operations retain their technical roles. A function name containing `query`,
`command`, or `service` grants no authority. Unknown calls remain failing
diagnostics; review and place the actual implementation at its architectural owner.
Keep SDK implementations of application-owned read ports in infrastructure, and
keep HTTP/SDK objects out of Domain/Application. Business-rule review remains
required: structural call analysis is not proof of arbitrary business semantics.

Conditional registration helpers may return a source-proven SDK registration decorator or an exact identity decorator. Arbitrary returned callbacks, receiver rebinding, executable identity annotations and hidden effects do not gain that proof. Inherited source methods retain their actual bodies and ownership; bounded SDK metadata route assembly permits only typed route-path inspection, never caller-selected attribute dispatch.

Frozen typed registration tables reuse the native source-bound handler/factory profile. This is delegation evidence only; operation classification, source ownership and exact effect-port checks remain independently required.

Repeated initializer bindings receive `@line.column` site suffixes (Python AST zero-based columns), so authorizing one assignment never authorizes a second assignment to the same name. Nested class identities retain every enclosing class.

For an indexed registry, an explicit profile configuration may provide the
`semantic-ownership` gate with its existing invocation, evidence and diagnostic
oracle, binding the owner-authorization negative control to the actual declared
source file and representation index. Select exactly one stable semantic ID and
verify its current leaf/index before applying the mutation. The positive gate
must pass; replacing its `authorized_constructors_and_factories` with an
unauthorized owner must fail with `owner must be an authorized constructor`.
The default root-row control assumes a flat registry. Keep every required gate
and control; do not suppress a stale selector or edit generated gate contracts.


### Local source ownership and work continuity

An ordinary `bcf ci graph audit` keeps its existing behavior. Request a separate local source decision explicitly:

```sh
bcf ci graph audit --repo-root /workspace/alice --source-registry /workspace/registry.json --source-owner alice --source-boundary checkpoint --format json
```

The registry is an operator-supplied ownership declaration, not authenticated contributor identity or provider approval. Version 1.0 has these exact fields:

```json
{
  "version": "1.0",
  "repository": "https://github.com/owner/project.git",
  "discovery_roots": ["/workspace"],
  "project_directories": ["distinctive_project_package"],
  "source_directories": ["distinctive_project_package", "tests", "docs", "governance"],
  "copies": [{"path": "/workspace/alice", "owner": "alice", "purpose": "bounded change", "retirement_boundary": "after reviewed integration", "state": "development"}],
  "refs": []
}
```

Use distinctive project-directory markers: discovery does not treat the copy list as a complete inventory. Independent repositories with the configured remote or local clone ancestry, linked worktrees and marker-bearing Gitless roots remain visible. Environment/cache directory names and symlink traversal are explicit scope exclusions; unavailable discovery is not successful empty discovery. Registry payload reads enforce the 8 MiB limit before allocation. The same regular nonsymlink file must remain stable during the query; duplicate JSON keys, including escaped aliases, and file replacement refuse before dependent graph work. Excessively nested JSON and cyclic source paths return an invalid-registry refusal before graph work. Exactly 8 MiB of valid input remains accepted. Traversal is bounded to 100,000 directories and local-origin chains to 32 repositories; unsupported populations refuse rather than truncate.

Copy states are `development`, `validation` or `deferred`. Every copy needs owner, purpose and retirement boundary. Branches associated with registered worktrees inherit their declared owner. Other local/private refs need exact `common_dir`, `ref`, `owner`, `purpose` and `retirement_boundary` records; remote-tracking refs, tags and the observed stash inventory are not inferred to be contributor work. Full stash-parent/history conservation remains separate.

`development` permits dirty work and reports unknown copies/refs as warnings. `checkpoint` requires the selected owner's registered checkout to be committed clean and its configured repository identity to match; unknown copies and unowned refs refuse before dependent graph work. A registered peer's dirty/unmerged work does not block it. Offline peer work and explicitly deferred offline work stay protected and visible as uncertainty. `retirement` always refuses: this query supplies no deletion authority. None of these results establishes complete workspace reconciliation or immutable release custody, and they do not automatically become a mandatory preflight rule.

Registry 1.1 adds required `workstreams`. Each record contains `id`, `contract`, `requirements`, `scope` and `attempts`; use canonical contract/requirement identities and a bounded operation scope. A workstream has one initial attempt. Each attempt contains `id`, `owner`, `common_dir`, `ref`, `state` (`active`, `paused`, `abandoned`, `completed`), `relation` (`initial`, `collaboration`, `experiment`, `continuation`, `replacement`), `predecessors`, `reason` and `dispositions`. Declared contract/requirements/scope identity cannot be duplicated under another ID. This is an explicit lineage check, not semantic similarity inference or authentication of the declaration.

Collaboration and experiments link their predecessor attempts and leave their source protected. A continuation/replacement needs one disposition per predecessor: `predecessor`, `kind` (`retained`), `ref` and `commit`. Both the predecessor ref and retained ref must still resolve to that exact observed commit. A dirty predecessor cannot be covered by a Git-ref assertion; its independent byte-preservation/retirement decision remains required. Ref equality, AST similarity and a valid lineage do not transfer CI proof or certify all source conserved. Version 1.0 remains ownership-only and reports lineage unavailable.
