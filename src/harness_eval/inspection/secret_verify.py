"""Opt-in liveness check for literal secrets found in agent configuration.

Used only by ``harness-security --verify-secrets``; nothing else imports it, so
every other command stays offline. A secret is checked only when its format
names the provider that issued it, and it is sent only to that provider's own
API, over HTTPS, in one read-only request:

- GitHub tokens (``ghp_``, ``gho_``, ``ghu_``, ``ghs_``, ``github_pat_``):
  ``GET https://api.github.com/user``
- Anthropic keys (``sk-ant-``): ``GET https://api.anthropic.com/v1/models``
- OpenAI keys (``sk-proj-``, or ``sk-`` carrying OpenAI's ``T3BlbkFJ``
  marker): ``GET https://api.openai.com/v1/models``

Any other value is never sent anywhere; its state is ``unknown``. Redirects
are refused, so a credential cannot follow a redirect to another host. Each
distinct secret is checked once per run. The secret itself never appears in a
result: a result carries only the state, the provider and a short reason.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from harness_eval.inspection.types import Finding, InspectionResult, Severity
from harness_eval.utils.paths import is_within
from harness_eval.utils.redact import redact_secrets

VERIFIED = "verified"
REJECTED = "rejected"
UNKNOWN = "unknown"

# Rules whose findings point at a concrete secret value this module can read
# back from the configuration.
VERIFIABLE_RULES = frozenset(
    {
        "mcp/no-plaintext-secrets",
        "hooks/env-credential-override",
        "security/credential-file-present",
    }
)

_TIMEOUT_SECONDS = 5.0
# Upper bound on distinct secrets checked in one run; the rest stay unknown.
_MAX_CHECKS = 50
# Bytes read from a committed secret file (`.env`, `credentials.json`).
_MAX_FILE_BYTES = 64 * 1024
_USER_AGENT = "harness-eval-secret-verifier"


@dataclass(frozen=True)
class Provider:
    """One issuer: the token format it issues and how to ask it about a token."""

    name: str
    pattern: re.Pattern[str]
    url: str
    headers: Callable[[str], dict[str, str]]


PROVIDERS: tuple[Provider, ...] = (
    Provider(
        name="github",
        pattern=re.compile(r"\b(?:gh[pous]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,251})\b"),
        url="https://api.github.com/user",
        headers=lambda secret: {
            "Authorization": f"Bearer {secret}",
            "Accept": "application/vnd.github+json",
        },
    ),
    Provider(
        name="anthropic",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
        url="https://api.anthropic.com/v1/models",
        headers=lambda secret: {"x-api-key": secret, "anthropic-version": "2023-06-01"},
    ),
    Provider(
        name="openai",
        # Project keys, and any other `sk-` key that carries OpenAI's
        # `T3BlbkFJ` marker. A bare `sk-` key without it is ambiguous (several
        # other vendors use `sk-`), so it is never sent to OpenAI.
        pattern=re.compile(
            r"\bsk-(?!ant-)(?:proj-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9_\-]*T3BlbkFJ[A-Za-z0-9_\-]*)"
        ),
        url="https://api.openai.com/v1/models",
        headers=lambda secret: {"Authorization": f"Bearer {secret}"},
    ),
)


@dataclass(frozen=True)
class Verification:
    state: str
    provider: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, str]:
        # The reason is built from fixed text and an exception type name;
        # redacting it as well keeps a secret out even if that ever changes.
        out = {"state": self.state, "reason": redact_secrets(self.reason)}
        if self.provider:
            out["provider"] = self.provider
        return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: the credential header must reach only the issuer."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _http_get(url: str, headers: dict[str, str]) -> int:
    """Return the HTTP status of one GET, without following redirects."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={**headers, "User-Agent": _USER_AGENT}, method="GET")
    try:
        # The URL is one of the fixed https provider endpoints in PROVIDERS.
        with opener.open(req, timeout=_TIMEOUT_SECONDS) as resp:  # nosec B310  # fixed https issuer URL, opt-in
            return int(resp.status)
    except urllib.error.HTTPError as e:
        return int(e.code)


def find_secrets(text: str) -> list[tuple[Provider, str]]:
    """Every provider-format token in *text*, each paired with its issuer."""
    found: list[tuple[Provider, str]] = []
    seen: set[str] = set()
    for provider in PROVIDERS:
        for m in provider.pattern.finditer(text):
            token = m.group(0)
            if token not in seen:
                seen.add(token)
                found.append((provider, token))
    return found


class SecretVerifier:
    """Checks each distinct secret once against the provider that issued it."""

    def __init__(
        self,
        http_get: Callable[[str, dict[str, str]], int] | None = None,
        max_checks: int = _MAX_CHECKS,
    ) -> None:
        self._http_get = http_get or _http_get
        self._max_checks = max_checks
        # Keyed by a digest, so the cache never holds the secret as a key.
        self._cache: dict[str, Verification] = {}

    @property
    def checks_made(self) -> int:
        return len(self._cache)

    def verify(self, provider: Provider, secret: str) -> Verification:
        digest = hashlib.sha256(f"{provider.name}\0{secret}".encode()).hexdigest()
        cached = self._cache.get(digest)
        if cached is not None:
            return cached
        if len(self._cache) >= self._max_checks:
            return Verification(UNKNOWN, provider.name, "verification limit reached")
        try:
            status = self._http_get(provider.url, provider.headers(secret))
        except (urllib.error.URLError, OSError, ValueError) as e:
            # Only the exception type is kept: nothing from the request, which
            # carries the secret, reaches the result.
            reason = e.reason if isinstance(e, urllib.error.URLError) else e
            if isinstance(reason, TimeoutError):
                result = Verification(UNKNOWN, provider.name, "timeout")
            elif isinstance(reason, str) and reason and secret not in reason:
                # A plain-string reason ("Connection refused") says more than "str".
                result = Verification(UNKNOWN, provider.name, f"network error: {reason[:120]}")
            else:
                result = Verification(
                    UNKNOWN, provider.name, f"network error: {type(reason).__name__}"
                )
        else:
            if 200 <= status < 300:
                result = Verification(VERIFIED, provider.name, "live key")
            elif status in (401, 403):
                result = Verification(REJECTED, provider.name, f"HTTP {status}")
            else:
                result = Verification(UNKNOWN, provider.name, f"HTTP {status}")
        self._cache[digest] = result
        return result


def _combine(results: list[Verification]) -> Verification:
    """One state for a finding: live if any secret is live, rejected only if all are."""
    for state in (VERIFIED, UNKNOWN):
        for r in results:
            if r.state == state:
                return r
    return results[0]


def _read_json_like(path: str) -> Any:
    from harness_eval.inspection.rules.mcp._shared import parse_config

    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    data, _ = parse_config(raw)
    return data


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)


def _mcp_candidates(finding: Finding) -> list[str]:
    from harness_eval.inspection.rules.mcp._shared import extract_servers

    data = finding.data or {}
    server, key = str(data.get("server", "")), str(data.get("key", ""))
    config = _read_json_like(finding.location.file)
    if not isinstance(config, dict):
        return []
    servers = extract_servers(config)
    if not isinstance(servers, dict):
        return []
    server_def = servers.get(server)
    if not isinstance(server_def, dict):
        return []
    for section in ("env", "headers", "http_headers"):
        mapping = server_def.get(section)
        if isinstance(mapping, dict) and isinstance(mapping.get(key), str):
            return [mapping[key]]
    # `args (...)`, `url (...)`, `command (...)`: the value sits inside a
    # longer string; read the fields that rule scans.
    return list(_strings([server_def.get(f) for f in ("args", "url", "command")]))


def _env_candidates(finding: Finding) -> list[str]:
    var = str((finding.data or {}).get("var", ""))
    try:
        settings = json.loads(Path(finding.location.file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    env = settings.get("env") if isinstance(settings, dict) else None
    value = env.get(var) if isinstance(env, dict) else None
    return [value] if isinstance(value, str) else []


def _file_candidates(finding: Finding, root: Path) -> list[str]:
    path = Path(finding.location.file)
    # The file was found by the scan; never read through a link out of it.
    if not path.is_file() or not is_within(path, root):
        return []
    try:
        with path.open("rb") as fh:
            return [fh.read(_MAX_FILE_BYTES).decode("utf-8", errors="replace")]
    except OSError:
        return []


def _candidates(finding: Finding, root: Path) -> list[str]:
    if finding.rule_id == "mcp/no-plaintext-secrets":
        return _mcp_candidates(finding)
    if finding.rule_id == "hooks/env-credential-override":
        return _env_candidates(finding)
    if finding.rule_id == "security/credential-file-present":
        return _file_candidates(finding, root)
    return []


def verify_finding(finding: Finding, root: Path, verifier: SecretVerifier) -> Verification:
    secrets = [s for text in _candidates(finding, root) for s in find_secrets(text)]
    if not secrets:
        return Verification(UNKNOWN, None, "unsupported format")
    return _combine([verifier.verify(provider, token) for provider, token in secrets])


def verify_results(
    results: list[InspectionResult],
    root: Path,
    verifier: SecretVerifier | None = None,
) -> list[InspectionResult]:
    """Attach a verification to each finding that reports a literal secret.

    A verified (live) secret is raised to an error: it is an active leak.
    Findings from other rules are returned unchanged.
    """
    verifier = verifier or SecretVerifier()
    out: list[InspectionResult] = []
    for r in results:
        if not any(d.rule_id in VERIFIABLE_RULES for d in r.diagnostics):
            out.append(r)
            continue
        diagnostics: list[Finding] = []
        for d in r.diagnostics:
            if d.rule_id not in VERIFIABLE_RULES:
                diagnostics.append(d)
                continue
            v = verify_finding(d, root, verifier)
            severity = Severity.ERROR if v.state == VERIFIED else d.severity
            diagnostics.append(replace(d, verification=v.to_dict(), severity=severity))
        out.append(
            replace(
                r,
                diagnostics=diagnostics,
                error_count=sum(1 for d in diagnostics if d.severity == Severity.ERROR),
                warning_count=sum(1 for d in diagnostics if d.severity == Severity.WARNING),
                info_count=sum(1 for d in diagnostics if d.severity == Severity.INFO),
            )
        )
    return out


def verification_counts(results: list[InspectionResult]) -> dict[str, int]:
    counts = {VERIFIED: 0, REJECTED: 0, UNKNOWN: 0}
    for r in results:
        for d in r.diagnostics:
            if d.verification:
                state = d.verification.get("state", UNKNOWN)
                counts[state] = counts.get(state, 0) + 1
    return counts


def verification_tag(verification: dict[str, str] | None) -> str:
    """Short terminal label, e.g. ``[verified: live key]``."""
    if not verification:
        return ""
    state = verification.get("state", UNKNOWN)
    reason = verification.get("reason", "")
    provider = verification.get("provider")
    if state == VERIFIED:
        detail = f"live {provider} key" if provider else "live key"
    elif provider:
        detail = f"{provider}, {reason}" if reason else provider
    else:
        detail = reason
    return f"[{state}: {detail}]" if detail else f"[{state}]"
