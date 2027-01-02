# Offline local governance

Build and inspect metadata-only tool manifests and validate local task, action,
workflow and routing contract documents. This public edition extracts reusable
checks from a private governance snapshot; it contains no actual tool inventory,
task queue, customer material, private history or machine configuration.

Python 3.10+; run from a clone:

```sh
python -m venv .venv
# Activate the venv using your platform's standard command.
python -m pip install -e ".[test]"
local-governance --pack-root examples/metadata-pack build
local-governance --pack-root examples/metadata-pack validate
local-governance --pack-root examples/metadata-pack doctor-all --workspace-root examples/synthetic-workspace
governance-contract --schema governance_assets/schemas/local-tool-task-receipt.v1.schema.json --document examples/task-receipt.synthetic.json --input-root examples
governance-bundle
python -m pytest -q
```

`build` writes only the selected pack's generated manifest files. `validate`,
`doctor` and `doctor-all` read declared files; they do not launch tools, connect
to a service, grant execution authority or prove current online status. Tool IDs
are configurable, unique safe path segments. Missing required fixture files block
the metadata check. The two example tools and the retired example are synthetic.

The installed manifest command uses its bundled, hash-pinned validator and schema;
it does not depend on a private sibling repository. `--pack-root` is explicit.
`--rcp-root` remains an advanced compatibility input; only the exact pinned public
edition bytes are accepted. Manifest commands are metadata, never executed here.

`governance-contract` checks JSON Schema with an empty reference Registry, verifies
a top-level payload hash when present, and checks every exact `{path, sha256}`
reference against local bytes under an explicit input root. Absolute or escaping
reference paths are blocked. No remote reference retrieval occurs. Hashes prove
byte identity, not factual truth. The referenced example capsule/slice/handoff/
envelope are inert bytes, not complete executable task contracts. Their individual
schemas are not recursively asserted by the receipt verifier.

## Scope

Included: generic discovery/task/action/workflow schemas, configurable manifest
build/validation/read-only doctor, synthetic request/receipt examples, and offline
payload/reference integrity checks. Published schemas retain their original
versions. A structural pass does not prove lifecycle transitions, business
completion, evidence truth, approval or publication permission.

The routing schema is the fixed historical 1.9.0 contract, for inspection and
structural validation only. Content-specific route ordering, deployed Skills,
current route selection and full routing validation belong to the self-media
workflow edition. They are not replaced by this package. The original workspace
task compiler/action executor and Registry projection are deliberately omitted;
there is no task execution command, background worker, UI or network service.

Use `PROVENANCE.json` and `THIRD_PARTY_NOTICES.md` for fixed sources, extraction
and licensing. Local tests are offline synthetic checks, not deployed-tool tests.

## Portable contract reference bundle

Version 0.1.1 includes `contracts/portable/v1/portable-contract-bundle.v1.json`
and the same bytes as installed package resources. `governance-bundle` reads the
installed copy; `governance-bundle --bundle-root contracts/portable/v1` reads an
explicit local copy. It verifies local hashes, schema structure, metadata
boundaries and four synthetic example schemas. It never installs or runs the
named tools, fetches sources, discovers a workspace, routes a job or grants
approval. Pin the root bundle digest from a trusted source separately; a
self-consistent rewritten bundle is not a signature or proof of origin.

Seven stable IDs preserve the original contract meanings: material manifest,
evidence bundle, content brief, review packet, service profile, closure run and
local tool event. See [bundle scope](contracts/portable/v1/README.md) and
`AVAILABILITY.json`. The optional native review renderer/lifecycle integration
is not distributed. Its frozen public intake schema remains a consumer copy;
another project's review receipt cannot replace its native behavior.

## Orchestration & Guard Modules (v0.2.0)

Version 0.2.0 adds three sanitized, domain-agnostic control-plane modules under the same offline metadata-and-gate philosophy:

1. **Stage-Lease Pipeline Orchestrator (`governance-pipeline`, `pipeline_lease_guard.py`, `pipeline_orchestrator.py`)**
   - Locks pipeline specifications by SHA-256 (`init`) and re-verifies spec integrity before each stage (`run`, fail-closed `RC=2` on tamper).
   - Issues short-lived digest-signed `_pipeline/stage_lease.json` tokens bound to `project_dir`, `stage_id`, `pipeline_sha256`, `expires_at_utc`, and `allowed_terminal_actions`.
   - Supports three worker modes: `command` (`shell=False`), `human_gate` (pauses with `RC=10` `AWAITING_HUMAN` until `approve --quote ...`), and `host_agent` (pauses with `RC=11` `AWAITING_HOST_AGENT` while keeping the stage lease active until `submit-host-output`).
   - Renders offline, script-free static HTML dashboards (`_pipeline/dashboard.html`) and structural visual diffs (`diff-visual`).

   ```sh
   governance-pipeline init --pipeline examples/orchestration/sample-hybrid-pipeline.v1.json --project-dir .tmp-run --input topic=quarterly-ops
   governance-pipeline run --project-dir .tmp-run
   governance-pipeline approve --project-dir .tmp-run --stage s2_human_review --quote "Approved by reviewer for synthesis"
   governance-pipeline run --project-dir .tmp-run
   ```

2. **Config-Driven PreToolUse Guard (`governance-pretooluse-guard`, `pretooluse_guard.py`)**
   - Evaluates tool-call JSON payloads against declarative policy files (`examples/orchestration/pretooluse-policy.synthetic.json`): enforces watchdog wrappers on heavy commands, verifies active stage leases (or audited `--bypass-pipeline-lease --bypass-reason` overrides) for protected terminal scripts, and blocks forbidden flags.

   ```sh
   governance-pretooluse-guard --policy examples/orchestration/pretooluse-policy.synthetic.json --event-file event.json --lease-root .tmp-run
   ```

3. **Declarative Route Table & Visual-Semantic Coupling Gate (`governance-visual-gate`, `visual_coupling_gate.py`)**
   - `recommend-route`: resolves platform, style profile, and page role (or alias) against a declarative JSON route table (`examples/orchestration/route-table.synthetic.json`), failing closed (`RC=2`) on unknown combinations.
   - `validate-spec`: checks `visual-coupling-spec.schema.v1.json` (using an empty JSON Schema `Registry()`), WCAG contrast (`>= 4.5:1`), safe canvas margins, cliché-icon bans, documentary rights/privacy flags, and mandatory binding of every data claim `anchor_id` to an explicit visual element.

   ```sh
   governance-visual-gate recommend-route --routes examples/orchestration/route-table.synthetic.json --platform portrait_feed --page-role step_roadmap --profile primary
   governance-visual-gate validate-spec --spec examples/orchestration/visual-spec.synthetic.json --routes examples/orchestration/route-table.synthetic.json
   ```

## Provider quota circuit breaker, TTL priority override & dual-end hooks

[`provider_quota_state.py`](provider_quota_state.py) (`governance-quota`) maintains
an offline, file-locked quota state per configured provider ID and layers a
time-bounded `priority_override` on top without touching provider APIs.

- **Circuit breaker**: an explicit `resetAt` or an error such as `Resets in 1h2m3s`
  restores `ok` at the deadline. With an unknown deadline, `exhausted` moves to
  `half_open` after 4 hours and admits at most one probe; a completed turn restores
  `ok`, while a quota error or 15-minute unconfirmed probe returns to `exhausted`.
- **TTL temporary priority override (`set-override`)**: records `order`,
  `expires_at` (or `--ttl-hours 25`), `extend_while_exhausted`, `clear_on_reset`,
  `clear_when_all_exhausted`, `reason`, and optional `cycle_resets_at` rollout
  cycle baselines. An active override auto-extends past `expires_at` while any
  watched provider remains `exhausted`, and auto-clears on explicit reset, rollout
  cycle advance, or when all preferred providers are exhausted. Temporary priority
  constrains online provider order only and never overrides task-difficulty model
  routing.

```sh
governance-quota init --state .tmp-run/quota-state.json --providers primary-provider,secondary-provider,tertiary-provider
governance-quota set-override --state .tmp-run/quota-state.json --providers primary-provider,secondary-provider,tertiary-provider \
  --ttl-hours 25 --order primary-provider,secondary-provider,tertiary-provider \
  --extend-while-exhausted tertiary-provider --clear-on-reset tertiary-provider \
  --clear-when-all-exhausted primary-provider,secondary-provider --reason "temporary priority window"
governance-quota status --state .tmp-run/quota-state.json --providers primary-provider,secondary-provider,tertiary-provider
governance-quota set-override --state .tmp-run/quota-state.json --providers primary-provider,secondary-provider,tertiary-provider --clear
```

- **Dual-end hook bridge examples** (both reading the same locked state file):
  - **Antigravity / supervisor end**: [`examples/orchestration/provider_quota_hook.py`](examples/orchestration/provider_quota_hook.py)
    and [`examples/orchestration/hooks.antigravity.sample.json`](examples/orchestration/hooks.antigravity.sample.json)
    inject `[实时额度]` (plus `[临时派单优先级]` when active) in `PreInvocation` and
    gate `PreToolUse` with half-open probe reservation and override-aware fallback suggestions.
  - **Codex end**: [`examples/orchestration/codex_quota_priority_hook.py`](examples/orchestration/codex_quota_priority_hook.py),
    [`examples/orchestration/hooks.codex.sample.json`](examples/orchestration/hooks.codex.sample.json),
    and [`examples/orchestration/quota-routing.synthetic.json`](examples/orchestration/quota-routing.synthetic.json)
    remain silent (`{}`) on `UserPromptSubmit` when all providers are `ok` without an
    override, guard against automated delegated-prompt spoofing, fail open on errors,
    never hard-block `ok` providers during an override, and deny `PreToolUse`
    `delegate_task` calls targeting an `exhausted` provider with a next-`ok` suggestion.

```mermaid
flowchart LR
    E1["Projection SQLite & Rollout JSONL"] --> Core["provider_quota_state.py (Locked State)"]
    E2["Verified User Claim / set-override CLI"] --> Core
    subgraph CoreGroup["Shared Local State"]
        Core --> CB["Circuit Breaker (ok / exhausted / half_open)"]
        Core --> TTL["TTL priority_override (expires_at / extend / auto-clear)"]
    end
    CB --> AG["Antigravity Hook (PreInvocation + PreToolUse)"]
    TTL --> AG
    CB --> CX["Codex Hook (UserPromptSubmit + PreToolUse)"]
    TTL --> CX
    AG --> Out1["Board & Override Injection / Probe Gate"]
    CX --> Out2["Silent-When-OK Context / Exhausted Deny + OK Fallback"]
```

Supply an explicit writable state path outside the checkout and explicit provider
IDs such as `("primary-provider", "secondary-provider")`. Pass direct user
statements such as `primary-provider 额度耗尽。` or `primary-provider 额度已重置。`
with an offset-aware timestamp only after authenticating a native user turn. Any
fallback is a suggestion for the host to validate before dispatch.

## About the Author

I’m [Bingcan (Lucas) Huang](https://tuyujia.com.cn/acan/), an insurance broker with a background in Chinese medicine who builds software with AI in his spare time.

You can also browse [my other tools](https://tuyujia.com.cn/acan/tools.html) or read [how I got here](https://tuyujia.com.cn/acan/cv/index.html).
