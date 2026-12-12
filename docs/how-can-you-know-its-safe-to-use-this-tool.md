# How Can You Know It's Safe to Use This Tool?

The Claude Code plugin marketplace is still young. There's no centralized vetting process, no mandatory code review, and no standard security baseline for plugins. Anyone can publish a plugin, and most users install them without a second thought. The reality is that plugins can read your files, run commands, and send data over the network. That makes the marketplace a potential vector for malware, data exfiltration, and supply chain attacks.

We don't think that's acceptable, especially for a tool like harness-eval that reads and analyzes your entire agent setup. So we've invested in making this plugin as safe and transparent as we can. Here's what we did and why.

## The short version

- It only reads. It never runs a script, a hook or a command from the folder
  you scan.
- On a local folder, the four main commands do not use the network.
- Anything that does use the network (looking up known vulnerabilities,
  checking whether a leaked key still works, asking an LLM) happens only when
  you pass the option for it.
- It reads agent configuration files only, up to fixed size limits.

## The same, in detail

- **Offline by default.** `harness-autonomy`, `harness-gate`, `harness-lint`
  and `harness-security` make no network calls on a local target. `harness-security --cve`
  (OSV lookup) and any LLM review are opt-in, and likely secrets are redacted
  before a prompt leaves the machine. An `https://` target for
  `harness-security` or `harness-lint` is fetched into a temporary directory
  (shallow `git clone` with hooks, submodules and non-HTTPS transports off, or
  a zip checked for unsafe paths and sizes before extraction) and deleted
  after the scan; see [`INSTALL.md`](INSTALL.md#cli-tool).
- **Secret verification is opt-in.** `harness-security --verify-secrets`
  checks whether a literal secret found in the configuration is live, and
  labels the finding `verified`, `rejected` or `unknown`. A secret is sent
  only to the provider that issued its format, in one read-only request:
  GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) to
  `api.github.com`, Anthropic keys (`sk-ant-`) to `api.anthropic.com`,
  OpenAI keys (`sk-proj-`) to `api.openai.com`. Any other value never leaves
  the machine and stays `unknown`. A live secret is raised to an error; the
  secret itself never appears in the output.
- **Nothing from the scanned tree executes.** Project YAML rules are
  declarative regexes, load only into `harness-lint --rules-from-target`, and
  carry effect `signal`, so they can never enter a gate. Python rule providers
  come only from the installed `harness_eval.rules` entry point. The two rules
  that ask what git tracks (`cross/script-untracked`,
  `cross/script-not-executable`) parse `.git/index` as a file; git itself runs
  only when you pass `--since` or scan a URL.
- **Bounded.** Scans read agent-setup files only, with limits (10 MB per file,
  250 MB total, 100,000 files, depth 50) adjustable per command.
- **One inventory.** Discovery, fingerprinting and watch mode share the same
  file inventory, so nothing is linted by one path and missed by another.

The formal analysis is in [`THREAT_MODEL.md`](THREAT_MODEL.md).

## What the tool can and can't access

harness-eval reads files inside the project directory you point it at. That's it. It uses path traversal protection (resolving symlinks, blocking `../` escapes) to make sure it never reads files outside your project boundary. It can't access your SSH keys, your cloud credentials, or files in other directories. If a malicious skill inside the project you're scanning tries to trick the tool into reading `/etc/passwd` or `~/.ssh/id_rsa`, the request is rejected.

## What data goes where

Not all commands behave the same way:

| Command | Sends data externally? | Where |
|---------|----------------------|-------|
| `lint` | No, unless the target is an `https://` URL | A URL target: the Git host or zip URL you name, to fetch it |
| `review` | Yes (CLI only) | Gemini or Anthropic API (your choice) |
| `security` | Scan: No, unless the target is an `https://` URL. With `--review`, `--cve` or `--verify-secrets`: Yes (CLI only) | A URL target: the Git host or zip URL you name, to fetch it. `--review`: Gemini or Anthropic API. `--cve`: package names and versions to OSV. `--verify-secrets`: each literal secret found, only to the provider that issued it (GitHub, Anthropic or OpenAI API) |
| `skill` | Lint: No. With `--rubric`: Yes (CLI only) | Gemini or Anthropic API |

When used as a Claude Code plugin, review and security commands run inside your existing Claude session. No additional API calls are made. The same applies when used as Cursor commands.

On a local directory or file, the lint command never contacts any external service. You can run it air-gapped. Only a target you give as an `https://` URL (a Git repository or a zip) is fetched over the network.

## How the code is protected

Every change to this tool goes through multiple layers of protection before it reaches you:

- **Two reviewers required.** Every pull request needs approval from two maintainers before it can merge to the main branch.
- **CI must pass.** Four automated checks (linting, type checking, tests, and a self-scan where the tool evaluates itself) must all pass before any merge.
- **No direct pushes.** Nobody can push code directly to the main branch, not even maintainers. Everything goes through a pull request.
- **Force pushes blocked.** History can't be rewritten on the main branch.
- **Release tags are restricted.** Only designated maintainers can create version tags that trigger a PyPI release. A compromised contributor account can't publish a malicious version.
- **Trusted Publishing.** PyPI releases use OpenID Connect tokens (no long-lived API keys). The publishing workflow can only run from the official GitHub repository.

## How we catch problems early

Before code even reaches a pull request, developers run pre-commit hooks that check for:

- **Hardcoded secrets** (gitleaks) - catches API keys, tokens, passwords, and private keys before they enter the repository
- **Python security issues** (bandit) - static analysis that flags dangerous patterns like unsafe deserialization, shell injection, and weak cryptography

These run automatically on every commit. If they find something, the commit is blocked.

## What happens if something goes wrong

We have a documented incident response plan in [SECURITY.md](../SECURITY.md). If a compromise is ever detected, we follow a 6-step process:

1. **Contain** - revoke compromised credentials, lock the repository, disable publishing
2. **Assess** - identify affected releases and determine the attack vector
3. **Yank** - remove compromised versions from PyPI and the plugin marketplace
4. **Notify** - create a GitHub Security Advisory and notify users with clear instructions
5. **Remediate** - fix the vulnerability, rotate all credentials, release a patched version
6. **Post-mortem** - document what happened and what we'll do to prevent it in the future

If you find a security issue, please report it to bkapner@redhat.com or csoceanu@redhat.com.

## The bottom line

We can't guarantee that every plugin in the marketplace is safe. But we can guarantee that we take the security of this one seriously. Every change is reviewed, tested, and gated. Every release is traceable. And if something ever goes wrong, we have a plan to handle it.
