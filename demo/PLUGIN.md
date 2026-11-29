# Use harness-eval inside Claude Code

harness-eval is also a Claude Code plugin. With the plugin you run the checks
from the `/` menu, and you get one extra command: a written review of your
setup.

The review is done by Claude in your current session. You do not need an LLM
API key.

## What you need

- Claude Code, signed in.
- `uv` on your machine. The plugin uses `uvx` to fetch the tool on demand. See
  [docs.astral.sh/uv](https://docs.astral.sh/uv/getting-started/installation/).
  Without `uv`, run `pip install harness-eval` first.

## Install the plugin

Type these three commands inside Claude Code, one at a time:

```
/plugin marketplace add redhat-community-ai-tools/harness-eval
```

```
/plugin install harness-eval@harness-eval
```

```
/reload-plugins
```

Five commands now appear in the `/` menu:

| Command | What it does | Uses the model? |
|---|---|---|
| `/harness-eval:harness-lint` | Quality report | No |
| `/harness-eval:harness-security` | Security scan | No |
| `/harness-eval:harness-gate` | Is the configuration broken? | No |
| `/harness-eval:harness-autonomy` | Can this merge with no person? | No |
| `/harness-eval:harness-review` | Written review of the whole setup | Yes, your Claude Code session |

To update the plugin later, run the install command again.

## Run the review

1. Open Claude Code in the project you want reviewed. To try it on a demo
   project, open Claude Code in `demo/setups/03-messy-skills`.
2. Type:

   ```
   /harness-eval:harness-review
   ```

   To review another folder, add its path:

   ```
   /harness-eval:harness-review path/to/project
   ```

3. Claude asks where to put the report: in the terminal, or in a Markdown
   file. Choose one.
4. Wait. Claude runs `harness-lint` for context, reads every skill, command,
   agent, instruction file and hook, and then writes the report.

## What the review gives you

- An inventory of the setup and its token budget.
- A verdict for each component: `KEEP`, `REVIEW` or `REMOVE`, with the reason.
- 21 cross-checks, for example "should this skill be a hook?" or "do two
  skills do the same job?".
- A numbered list of suggestions.

## Why no API key is needed

The CLI command `harness-eval harness-review` calls a model API, so it needs a
key for Gemini, Anthropic or an OpenAI-compatible server.

The plugin works differently. It gives Claude Code the rubric and the lint
results, and the Claude in your session does the reading and the judging. It
uses your normal Claude Code usage and nothing else.

## Good to know

- The review is a model's judgment. Two runs can word things differently. The
  other four commands are deterministic and always give the same result.
- The review reads your files inside your Claude Code session. It does not
  send them anywhere else.
- A review takes longer than a scan: minutes for a large setup, not seconds.
- Use `harness-lint` and `harness-security` for checks you want to repeat or
  automate. Use the review when you want advice.
