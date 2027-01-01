# Threat Model

## What this tool protects

harness-eval is a static analysis tool for AI agent setups: instruction files,
skills, commands, hooks, agents, MCP configurations and pipeline harnesses. It
auto-detects the tools a repository uses (Claude Code, Cursor, Copilot,
Gemini CLI, Codex, OpenCode, Windsurf, Cline, fullsend), builds one component
graph across them, and runs deterministic rules against it. No LLM and no
network (unless you give `harness-lint` or `harness-security` an `https://` URL
to fetch, or opt into a networked check); the same answer every run.

Every rule declares its **effect** — what a finding means — and the four
commands select on that declaration:

| Command | Runs | Purpose |
|---------|------|---------|
| `harness-autonomy` | `block` + `policy` rules at gating or provisional tier | The merge decision: can this change land without a person? |
| `harness-gate` | `block` rules at gating tier | Is the configuration broken? |
| `harness-security` | `policy` + `signal` rules, security `block` rules, YARA, optional OSV lookup and secret verification | What should a security reviewer read? |
| `harness-lint` | `advice` rules plus system analysis | How healthy is the setup? |

## Attacker model

The primary attacker is a **malicious or compromised component** installed into
an AI agent setup. This includes:

- Skills, commands, or hooks contributed by untrusted authors
- Third-party modules installed via package managers
- MCP server configurations pointing to attacker-controlled endpoints
- Prompt injection payloads embedded in documentation or agent instructions

The attacker has write access to one or more setup files but does not control
the host OS or the AI runtime itself.

## Trust boundaries

| Boundary | Trusted side | Untrusted side |
|----------|-------------|----------------|
| Local files | User-authored instruction files, project config | Third-party skills, community modules |
| MCP servers | Locally configured servers | Remote endpoints, localhost proxies |
| Agent instructions | User-written system prompts | AI-generated or imported content |
| Hook scripts | Project-owned scripts | Scripts referencing external URLs or piping to shell |
| Suppressions and policy | CODEOWNERS-protected files | Files editable by any contributor |

## What it defends against

- **Credential theft**: detects references to sensitive paths (~/.ssh,
  ~/.aws/credentials), environment variables ($OPENAI_API_KEY), and taint
  flows from credential sources to network sinks
- **Data exfiltration**: flags network calls that carry file contents or
  secrets, including cross-component flows where one skill reads credentials
  and another has network access
- **Prompt injection**: identifies coercive overrides, stealth persistence
  instructions, and prompt exfiltration patterns
- **Privilege escalation**: detects permission escalation in agent instructions,
  confused deputy attacks where agents reference skills with capabilities they
  explicitly disallow
- **Obfuscation**: flags base64-encoded payloads, encoded strings, and reverse
  shell patterns
- **Supply chain risks**: validates MCP server configurations, detects
  cross-component flows through phantom MCP tool references, and scans for
  known CVEs via OSV.dev

## Network use

Every command is offline on a local target unless one of these opt-in flags
is passed. Separately, `harness-lint` and `harness-security` fetch a target
given as an `https://` URL (a shallow `git clone` or a zip download, HTTPS
only) into a temporary directory that is deleted after the scan; nothing
fetched is executed, and `--fix`, `--watch`, `--rules-from-target`, `--since`
and `--verify-secrets` are refused for such a target.

- `harness-security --cve` sends dependency names and versions to OSV.dev.
- `harness-security --review` (and `harness-review`) sends component text to
  the configured LLM provider, with likely secrets redacted first.
- `harness-security --verify-secrets` checks whether a literal secret reported
  by `mcp/no-plaintext-secrets`, `hooks/env-credential-override` or
  `security/credential-file-present` is live. Only a value whose format names
  its issuer is checked, and it is sent only to that issuer, in one read-only
  HTTPS request with a 5-second timeout, no retries and no redirects:
  GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) to
  `GET https://api.github.com/user`, Anthropic keys (`sk-ant-`) to
  `GET https://api.anthropic.com/v1/models`, OpenAI keys (`sk-proj-`, or
  `sk-` with OpenAI's `T3BlbkFJ` marker) to
  `GET https://api.openai.com/v1/models`. Any other value, including a bare
  `sk-` key that several vendors issue, is never sent and is reported as
  `unknown`. Each distinct secret is checked once, at most 50 per run, and
  the secret never appears in terminal, JSON or SARIF output. A scanned
  repository can therefore cause at most those requests to those three hosts,
  and learns nothing from them. Run it where outbound requests are not
  rewritten: a proxy that injects its own credentials for these hosts makes
  every key look live.

These flags never apply to `harness-lint`, `harness-gate` or
`harness-autonomy`.

## What it does NOT defend against

- **Runtime behavior**: the tool performs static analysis only; it cannot
  observe what an AI agent actually does at runtime
- **LLM hallucination or misuse**: if the model generates harmful output from
  benign instructions, that is outside the scope of static setup analysis
- **Network-level attacks**: man-in-the-middle, DNS hijacking, or attacks on
  the transport layer are not detectable from setup files
- **Logic bugs in user code**: the tool checks setup configuration, not
  application correctness
- **Fully trusted insiders**: if an attacker controls the entire project
  including CODEOWNERS, branch protection, and all trust-sensitive files
  described below, they can disable checks. The trust model below is designed
  to limit this — not by preventing a full project owner from disabling the
  tool, but by ensuring that **a contributor who can edit scanned files cannot
  silently suppress findings** unless the project has granted them that
  authority.

## Trust model for suppressions, baseline and policy

Three mechanisms let a user acknowledge or suppress findings. Each carries a
trust assumption about who may edit the file:

### Inline suppressions

`<!-- evaluator-ignore: rule/id -->` (file-wide) and
`<!-- evaluator-ignore-next-line: rule/id -->` (single line) suppress findings
in the file where they appear. In YAML and TOML files (which have no HTML
comments), the hash-comment form is used instead:
`# evaluator-ignore: rule/id` and `# evaluator-ignore-next-line: rule/id`.
The comment syntax is chosen by file extension (`.yaml`, `.yml`, `.toml`).

Because the suppression lives inside the scanned
file, anyone who can edit that file can write one, so what it may waive is
restricted:

- **`block`-effect rules ignore inline suppressions**, in every command. A
  scanned file cannot waive its own blocking defects: the finding is reported
  as usual and `harness-autonomy` keeps its `FAIL` verdict. This stops a
  contributor from disabling a gate by adding a comment to the component that
  trips it.
- **`policy`, `signal` and `advice` rules remain inline-suppressible**, in
  every command. A suppressed finding is removed from the findings, but it is
  never silent: `harness-security`, `harness-lint` and `harness-autonomy`
  print how many findings inline comments suppressed, and carry the count in
  JSON (`inline_suppressed`; `coverage.inline_suppressed` and
  `evidence.inline_suppressions` for autonomy) and SARIF
  (`inlineSuppressed` in the run properties).
- **`--show-suppressed` reports them anyway.** The suppressed findings are
  listed, marked `(suppressed)` in the terminal, `"suppressed": true` in JSON
  and with an `inSource` SARIF suppression, and they count toward
  `--fail-on-*`, `--enforce strict` and the `harness-autonomy` verdict. A
  reviewer or CI job that does not trust the scanned files to waive their own
  findings passes this flag. Without it, exit codes are unchanged.
- **`harness-security` enables `--show-suppressed` automatically for fetched
  targets** (an `https://` URL or a `.zip` file, including a local `.zip`).
  A downloaded skill could suppress its own findings with inline comments;
  treating them as visible by default closes this bypass. A skill downloaded
  by hand and scanned as a local directory still needs `--show-suppressed`.

**Trust assumption:** for non-block rules, an inline suppression is trusted
when the file is reviewed by a human before merge. In an auto-merge flow
(ADLC), where changes may land without human review, a contributor could add a
suppression to hide a policy finding and turn `REVIEW_REQUIRED` into `PASS`.
Projects using `harness-autonomy` in an auto-merge policy should either run it
with `--show-suppressed`, so inline comments cannot change the verdict, or
protect instruction files with CODEOWNERS or equivalent review requirements so
that suppression edits require approval.

### Baseline file

`harness-eval baseline . --output .harness-eval-baseline.json` captures
current findings. Subsequent runs with `--baseline` treat baselined findings
as pre-existing and exclude them from the verdict. `harness-autonomy` counts
baselined suppressions in its `coverage` block rather than hiding them.
Unlike an inline comment, a baseline applies to every rule effect, including
`block`: it is project-level configuration, not part of the scanned content.

**Trust assumption:** the baseline file records the state of the setup at a
point in time. A contributor who can edit the baseline file can mark new
findings as pre-existing. The baseline file should be protected by CODEOWNERS
or kept outside the scanned tree so that only trusted reviewers can update it.

### `--since REF`

`--since` hides findings that already existed at a git ref. The ref is a
command-line argument, so it carries the trust of the CI configuration that
passes it, like `--exclude`. It is resolved once with
`git rev-parse --verify REF^{commit}` (a ref that starts with `-` is
rejected), and the tree is copied raw with `git ls-tree` and
`git cat-file --batch` into a temporary directory: no checkout, no hooks, no
filter drivers, no shell. Paths go through `safe_join()`, symlinks are kept
only when they resolve inside the copy, excluded files are never written, and
a blob over `--max-file-bytes` is replaced by a sparse placeholder of the same
size so the scan of the ref trips the same limit.

The copy also gets a `.git/index` that records the mode git had for each
exported file (object ids are zero), so the rules that read the index see the
same facts on the base as on the target.

### Reading the git index

`cross/script-untracked` and `cross/script-not-executable` need to know what
git tracks and with which mode. They read `.git/index` (following a `.git`
file to a linked worktree or a submodule) with a parser in
`utils/git_index.py`; git is not run, so nothing in the scanned repository's
git configuration (`core.fsmonitor`, hooks, filters, aliases) can act on the
scan. The parser reads the path, mode and stage of each entry, bounds every
offset against the file size, and returns nothing for a split index, a sparse
index, an unknown version or a truncated file; the rules are then silent. The
index is data from the scanned tree: a crafted one can hide or produce
findings of these two rules for its own repository, and nothing else.

**Trust assumption:** a ref the change under review can move (for example its
own branch) can make the change's findings look pre-existing. An auto-merge
policy should pass the protected base, such as `origin/main` or the pull
request's base SHA.

`--exclude` patterns are command-line flags set by whoever invokes the tool,
not by the scanned content, so they carry the trust of the CI configuration
that passes them.

### Autonomy policy file

```yaml
# .harness-eval/autonomy-policy.yaml
accept:
  - rule: harness/image-unpinned
    file: harness/*.yaml
    reason: platform images float by design; tracked in SEC-42
```

The policy file tells `harness-autonomy` which `policy` findings the project
has accepted. Accepted findings appear as `waived` with the recorded reason;
they are never hidden. Only `policy` rules can be accepted — a `block` rule in
the policy file is logged as a policy-file problem and the entry is not
applied.

**Trust assumption:** the policy file is an explicit trust decision. A
contributor who can edit it can waive any policy finding, turning a
`REVIEW_REQUIRED` verdict into `PASS`. The policy file should be:

- **Kept outside the repository** (e.g., a separate config checkout or a path
  managed by the CI system such as `/opt/harness-policy/`), or
- **Protected by CODEOWNERS** so that changes require approval from a
  designated reviewer.

[`handling-findings.md`](handling-findings.md) and [`auto-merge.md`](auto-merge.md) show both approaches. Without either, an auto-merge pipeline
trusts contributors not to widen their own trust boundaries.

## Mitigations and layered defense

harness-eval is one layer in a defense-in-depth strategy:

1. **Static analysis** (this tool): catch configuration defects and trust
   boundary changes before deployment
2. **CI gating**: `harness-autonomy` provides a three-outcome verdict (PASS,
   FAIL, REVIEW_REQUIRED) for merge policies. `harness-gate` gates on
   validated block rules. `harness-security` surfaces security-relevant
   findings for human review
3. **Baseline suppression**: adopt incrementally without alert fatigue using
   `harness-eval baseline`; `harness-autonomy` reports suppressed findings in
   its coverage block
4. **Bound evidence**: JSON and SARIF output carry coverage (which rules ran,
   which did not apply and why), scan evidence (setup fingerprint, git
   revision, digests of the rule catalog, severity configuration and policy
   file), enabling audit and caching of verdicts
5. **LLM-assisted review**: optional semantic review mode for deeper analysis
   of flagged components
6. **SARIF integration**: export findings to GitHub Code Scanning for
   visibility across the team
