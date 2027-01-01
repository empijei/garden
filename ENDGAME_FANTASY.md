# Garden Endgame Fantasy

**Goal:** Ensure that once a repository completes initial `garden` adoption, escape hatches (`legacyconversions` and `uncheckedconversions`) can only ever shrink—never silently grow—by combining diff-aware linter warnings, automated code-review tooling for human reviewers, and explicit guardrails that instruct LLMs and coding agents never to introduce new escape hatches.

---

## 1. Core Principles & Invariants

Every enforcement mechanism for escape-hatch governance adheres to four invariants:

1. **Zero New Escape Hatches After Initial Adoption (The Ratchet)**
   - Initial onboarding (`gardenmigrate`) may wrap existing untrusted call sites in `legacyconversions` so a codebase compiles immediately.
   - After that baseline is established, **no new `legacyconversions` call sites** may be introduced, and **no new `uncheckedconversions` call sites** may be added without explicit security review and documented justification.
   - Existing `legacyconversions` debt is strictly monotonic-decreasing (burndown only).

2. **Actionable Linter Warnings on Every New Bypass**
   - `gardenlint` treats every `legacyconversions` and `uncheckedconversions` usage as a first-class diagnostic, distinguishing between **baselined pre-existing debt** and **newly introduced call sites**.
   - New usages trigger immediate warnings/errors in local runs and CI, with diagnostic messages that point directly to the safe-by-construction alternative (e.g., parameterized `TrustedSQL`, `os.Root`, `TrustedHTML`, `WriteHTML`) rather than merely naming the banned symbol.

3. **High-Signal Tooling for Human Reviewers**
   - Reviewers should never have to spot a subtle `legacyconversions` or `uncheckedconversions` import buried in a large diff.
   - Automated review tooling surfaces every added or modified escape hatch directly on the pull request (inline review comments, SARIF annotations, PR summary tables, and automatic security-reviewer assignment) so reviewers can block or scrutinize bypasses with minimal friction.

4. **Explicit LLM & Coding-Agent Guardrails**
   - Coding agents naturally reach for `legacyconversions` or `uncheckedconversions` to make a compile error go away quickly.
   - Every surface an LLM reads—repository instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, Copilot instructions), `garden` package doc comments, agent skills (`tools/skills/`), and `gardenlint` diagnostic output—must explicitly forbid adding new `legacyconversions` or `uncheckedconversions` after initial adoption and direct the agent to refactor to safe `garden` idioms instead.

---

## 2. Enforcement Surface & Component Layout

```text
garden/
├── tools/
│   ├── go.mod               # Separate tooling module (golang.org/x/tools)
│   ├── gardenlint/          # Baseline/ratchet mode + diff-aware warnings for new conversions
│   ├── gardenreview/        # PR/diff analyzer & reviewer bot (inline flags, SARIF, audit checks)
│   ├── skills/
│   │   ├── garden-adopt/        # Generates initial baseline + installs LLM instruction guardrails
│   │   └── garden-burndown/     # Shrinks baseline as legacyconversions are removed
│   └── templates/
│       ├── AGENTS.md.tmpl       # Drop-in LLM policy snippet forbidding post-adoption escape hatches
│       └── github-workflow.yml.tmpl # CI & PR reviewer annotation workflow
└── docs/
```

---

## 3. Escape-Hatch Enforcement Matrix

| Escape Hatch | Post-Adoption Policy | Linter Behavior (`gardenlint`) | Reviewer Tooling | LLM / Agent Guidance |
| :--- | :--- | :--- | :--- | :--- |
| **`legacyconversions`** | **Strictly forbidden** for any new or newly touched code; existing sites may only be removed. | Emits a warning/error on any call site not present in the recorded adoption baseline (or on any diff-added line). | Flags added lines inline on PRs, blocks merge in CI by default, and tracks net delta (`+N / -M`) in PR summary. | Hard prohibition in agent instructions, doc comments, and lint messages: *"Never introduce `legacyconversions` to fix a compile error; refactor to safe `garden` types."* |
| **`uncheckedconversions`** | **Restricted** to audited runtime boundaries where compile-time constants are provably impossible. | Emits a warning on every new call site (and optionally requires a structured justification comment / allowlist entry). | Auto-requests review from security owners (`CODEOWNERS` / reviewer bot), highlights the exact trust boundary in PR comments, and requires explicit sign-off. | Hard prohibition by default: *"Never add `uncheckedconversions` autonomously; stop and ask a human reviewer if no safe-by-construction API fits."* |

---

## 4. Phased Execution Plan (Dependency-Ordered)

### Phase 1 — Linter Ratchet & Diff-Aware Warnings (`tools/gardenlint`)
1. **Escape-Hatch Analyzer Enhancement:**
   - Detect all imports and call sites of `*/legacyconversions` and `*/uncheckedconversions` (including aliased imports and indirect helper wrappers).
   - Emit rich diagnostics tailored for both humans and LLMs explaining *why* the conversion is flagged and which safe `garden` constructor or combinator to use instead.
2. **Baseline / Ratchet Mode:**
   - Support a checked-in baseline file (e.g., `.garden-baseline.json`, generated during initial `gardenmigrate` adoption) recording existing `legacyconversions` and audited `uncheckedconversions` locations.
   - Any call site absent from the baseline triggers a linter warning/error; removing a baselined site prompts shrinking the baseline.
   - Support a `--diff` / git-range mode so CI can immediately flag newly introduced conversions even in repositories without a baseline file.

### Phase 2 — Reviewer Tooling (`tools/gardenreview` & CI Integrations)
1. **PR & Diff Flagging:**
   - Emit SARIF and GitHub/GitLab inline review annotations on every PR line that introduces a new `legacyconversions` or `uncheckedconversions` call or import.
   - Post a concise PR summary showing net escape-hatch delta (`legacyconversions: +0 / -4`, `uncheckedconversions: +1`) so reviewers see regressions at a glance.
2. **Review Gating & Ownership:**
   - Provide ready-to-use `CODEOWNERS` / security-approval templates and optional justification-comment validation (e.g., requiring a linked security review or `// garden:audit <reason>` annotation for `uncheckedconversions`).
   - Flag attempts to manually inflate `.garden-baseline.json` in a PR so baseline additions require the same security review as the code change itself.

### Phase 3 — LLM & Coding-Agent Guardrails
1. **Package & Symbol Docstrings:**
   - Add prominent, machine-readable warnings in Go doc comments on every `legacyconversions` and `uncheckedconversions` package and function stating that they must never be used in new code or to silence compiler errors after initial adoption.
2. **Repository Agent Instructions (`AGENTS.md` / `CLAUDE.md` / Skills):**
   - Ship a drop-in instruction snippet installed automatically by `garden-adopt` that explicitly forbids coding agents from adding `legacyconversions` or `uncheckedconversions` post-adoption.
   - Update `tools/skills/garden-adopt` and `tools/skills/garden-burndown` so agents:
     - Only use `legacyconversions` during the mechanical initial adoption pass via `gardenmigrate`.
     - Never reach for `legacyconversions` or `uncheckedconversions` during feature work, bug fixes, or burndown; if a safe-by-construction refactor appears blocked, the agent must surface the blocker to a human instead of inserting a bypass.
3. **Self-Correcting Linter Feedback Loop:**
   - Craft `gardenlint` warning text so that when an agent runs tests/linters after editing code, the diagnostic unambiguously instructs it to remove the escape hatch and use the typed safe API.

---

## 5. Verification Strategy

1. **Linter & Ratchet Tests (`analysistest` + integration fixtures)**
   - Verify that newly added `legacyconversions` and `uncheckedconversions` call sites trigger warnings, while baselined sites remain quiet (or informational) until burned down.
   - Verify that aliased imports, wrapper functions, and baseline-file inflation are all caught.
2. **Reviewer Tooling Tests**
   - Test diff-scanning against sample PR patches: adding a new conversion emits an inline annotation and non-zero/warning status; removing one reports a positive burndown delta.
3. **Agent / LLM Compliance Checks**
   - Evaluate common coding-agent prompts (e.g., fixing a `TrustedSQL` or `TrustedHTML` compile error in a post-adoption repo) to confirm that repo instructions, doc comments, and `gardenlint` diagnostics reliably steer agents away from `legacyconversions` and `uncheckedconversions` toward safe-by-construction refactors.

---

## 6. Open & Settled Design Decisions

1. **Warnings vs. Errors:** Default to surfacing clear linter warnings (configurable to hard CI errors via flag) for new `legacyconversions` and `uncheckedconversions`, while keeping reviewer-facing PR flags active so nothing slips through silently.
2. **Baseline Integrity:** Treat `.garden-baseline.json` (or equivalent allowlist) as security-sensitive—only removals are routine; additions must be flagged by reviewer tooling just like new `uncheckedconversions`.
3. **Defense in Depth for LLMs:** Do not rely on a single prompt file to stop agents from inserting bypasses. Combine repository instructions, Go doc comments, skill guidance, and `gardenlint` diagnostics so the constraint is visible at every point in an agent's read-edit-test loop.
