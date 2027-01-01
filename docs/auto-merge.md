# Using harness-autonomy in an auto-merge policy

## In plain words

Some teams let a bot merge pull requests that an AI agent wrote, with no
person reading them. Something then has to decide which pull requests are safe
to merge that way.

`harness-autonomy` gives that decision one input. It looks at the agent
configuration in the change and answers one of three things:

- **`PASS`** (exit 0): nothing is broken, and nothing in the configuration
  is waiting for a person's decision.
- **`FAIL`** (exit 1): something is broken. For example, a hook runs a script
  that is not there. The change should not merge.
- **`REVIEW_REQUIRED`** (exit 2): nothing is broken, but the change does
  something a person should agree to. For example, it turns off the
  permission prompt. A person decides, and can record the decision so the
  question is not asked again.

It only reports things it can prove from the files. It never fails a change
because of a guess or a style opinion.

It does not decide whether the code in the pull request is good. That is the
job of tests, CI and branch protection.

The rest of this page is the detail.

## The three kinds of evidence

An agent-driven development lifecycle merges some changes without a human in
the loop. The policy that decides which ones needs evidence it can trust, and
a configuration check is one of three kinds of deterministic evidence it
should have:

| Evidence | Question | Who produces it |
|----------|----------|-----------------|
| Repository preconditions | Does this repo have branch protection, required checks, CODEOWNERS? | the forge, checked once |
| Facts about the change | Is CI green on this exact SHA? Does the diff touch a protected path? Is a reviewer thread still open? | the CI system, every change |
| **Configuration health** | **Does the agent configuration this change ships actually work, and did the change widen any trust boundary?** | **`harness-autonomy`, every change** |

`harness-autonomy` is built to be that third input, and nothing more. A run prints:

```
harness-autonomy: my-repo
Verdict: REVIEW_REQUIRED

Policy (needs a decision) (1):
  hooks/permission-prompt-disabled	.claude/settings.json	permissions.defaultMode is 'bypassPermissions' ...

Coverage:
  components: 1 claude_md, 2 command, 1 hooks, 1 mcp_config, 3 skill
  rules: 41 ran of 47 selected
  not applicable (no agent component in the setup): agent/description-required, ...

Evidence:
  fingerprint: 3f9c...   revision: 7b1e2d...   rules digest: a41c...
```

What it holds to:

- **Only facts.** It runs `block` and `policy` rules at gating or provisional
  tier. A pattern match, a taint path or a style judgment never enters it. The
  exact list is generated into
  [`rules-reference.md`](rules-reference.md#rules-harness-autonomy-runs)
  and changes only when a rule changes its own declaration.
- **About the change, not the history.** With `--since <git ref>` (or
  `--compare <checkout of the base revision>`) only findings the change
  introduced decide the verdict; the rest are listed under `pre_existing`.
  `--since` reads the base from git into a temporary directory, without
  touching the working tree or running hooks. The GitHub Action does this on
  pull requests by default.

  ```bash
  harness-eval harness-autonomy . --since origin/main
  ```

- **Three outcomes.** `PASS` (exit 0): no defect, no unaccepted policy fact.
  `FAIL` (exit 1): a defect; the change is wrong. `REVIEW_REQUIRED` (exit 2):
  the change introduces a policy fact that a person has not accepted yet.
  Usage errors (bad path, unknown flag) exit 64 and internal errors exit 70,
  so callers can distinguish a verdict from a broken invocation.
- **Require components.** With `--require-components`, a scan that discovers
  zero components is a `FAIL` (exit 1) instead of `PASS`. This catches
  misconfigured CI paths, over-broad `--exclude` patterns, and checkout steps
  that did not fetch the right files. The JSON output includes a
  `no_components` field when the flag triggers. Without the flag the behaviour
  is unchanged: an empty scan is `PASS`.
- **Accept once, not every time.** A repository records the policy facts it
  accepts in a file kept out of the scanned tree or protected by CODEOWNERS.
  Accepted findings appear as `waived` with the recorded reason; they are never
  hidden, and a `block` rule cannot be accepted.

  ```yaml
  # .harness-eval/autonomy-policy.yaml
  accept:
    - rule: harness/image-unpinned
      file: harness/*.yaml          # optional glob, relative to the scan root
      reason: platform images float by design; tracked in SEC-42
  ```

- **Bound to what was scanned.** The JSON and SARIF output carry `coverage`
  (which rules ran, which did not apply and why, skipped composed layers,
  baseline and inline-comment suppressions) and `evidence` (setup fingerprint,
  git revision, digests of the rule catalog, the severity configuration and
  the policy file).
  Two runs with the same fingerprint, revision and digests are the same
  evaluation, which is what a policy engine needs to cache or audit a verdict.
- **A versioned shape.** The JSON output starts with `schema_version` and has
  a published JSON Schema (`harness-eval schema harness-autonomy`). Fields are
  only added within a major schema version; a removed, renamed or retyped
  field bumps it. [`json-output.md`](json-output.md) has the policy
  and the schemas for the other commands.
- **Quiet where its facts do not apply.** An agent or skill that a pipeline
  harness runs lives in that harness's sandbox, so Claude Code permission facts
  (`tools`, `allowed-tools`) are not reported for it.

A minimal wiring, as a GitHub Actions step:

```yaml
- uses: redhat-community-ai-tools/harness-eval/.github/actions/harness-eval@v8.3.0
  with:
    autonomy-policy: .harness-eval/autonomy-policy.yaml   # optional
    autonomy-allow-review: "false"   # REVIEW_REQUIRED fails the step; set "true" to let a human gate it instead
    show-suppressed: "true"          # inline evaluator-ignore comments cannot change the verdict
```

`show-suppressed` matters for auto-merge. Without it, a contributor can
add an inline `<!-- evaluator-ignore: rule/id -->` comment to a scanned
file and hide a `policy` finding, turning a `REVIEW_REQUIRED` verdict
into `PASS` with no human in the loop. Setting `show-suppressed: "true"`
makes those suppressed findings count toward the verdict, so the inline
comment cannot silently weaken the gate. The flag is passed to
`harness-autonomy`, `harness-security` and `harness-lint`. If your
instruction files are already protected by CODEOWNERS or an equivalent
review requirement, suppression edits require approval anyway and the
flag is optional.

For a check that feeds an auto-merge decision, pinning by commit SHA
(e.g. `@<full-sha>`) is the strictest option because a tag can be
force-pushed.

The step's `autonomy-verdict` output is `PASS`, `FAIL` or `REVIEW_REQUIRED`;
a policy engine (for example a Gemara control evaluated by ComplyTime) reads
it together with the JSON evidence block. What this check does **not** decide:
whether the PR itself is safe to merge. That is the first two rows of the
table above.
