"""Tests for the opt-in secret liveness check (`harness-security --verify-secrets`).

No test touches the network: the HTTP call is replaced in every test, and the
guard fixture fails any test that reaches a real socket through urllib.
Fake tokens are assembled at run time so secret scanners do not flag this file.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli
from harness_eval.inspection import secret_verify
from harness_eval.inspection.secret_verify import (
    REJECTED,
    UNKNOWN,
    VERIFIED,
    SecretVerifier,
    Verification,
    _combine,
    find_secrets,
    verification_tag,
)

GITHUB_TOKENS = {
    "ghp": "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8",
    "gho": "gho_" + "Z9y8X7w6V5" * 3 + "U4t3S2",
    "ghu": "ghu_" + "Q1w2E3r4T5" * 3 + "Y6u7I8",
    "ghs": "ghs_" + "P0o9I8u7Y6" * 3 + "T5r4E3",
    "github_pat": "github_pat_" + "11ABCDEFG0" * 3 + "_" + "abcdefghij" * 6,
}
ANTHROPIC_KEY = "sk-ant-api03-" + "Kq7Lm2Np9Rs4" * 4
OPENAI_PROJECT_KEY = "sk-proj-" + "Hd8Jf3Kg6Lh1" * 4
OPENAI_LEGACY_KEY = "sk-" + "Ab3Cd5Ef7Gh9Ij1Kl3Mn" + "T3BlbkFJ" + "Op5Qr7St9Uv1Wx3Yz5Ab"
AMBIGUOUS_SK_KEY = "sk-" + "a1b2c3d4e5f6" * 4

ALL_SECRETS = [*GITHUB_TOKENS.values(), ANTHROPIC_KEY, OPENAI_PROJECT_KEY, OPENAI_LEGACY_KEY]


class FakeHttp:
    """Records each request and answers with a fixed status or exception."""

    def __init__(self, answer: int | BaseException = 200) -> None:
        self.answer = answer
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url: str, headers: dict[str, str]) -> int:
        self.calls.append((url, dict(headers)))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("test attempted a real network connection")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def fake_http(monkeypatch: pytest.MonkeyPatch) -> FakeHttp:
    fake = FakeHttp(200)
    monkeypatch.setattr(secret_verify, "_http_get", fake)
    return fake


def _write_mcp(root: Path, env: dict[str, str], name: str = "svc") -> Path:
    path = root / ".mcp.json"
    path.write_text(
        json.dumps({"mcpServers": {name: {"command": "node", "args": ["s.js"], "env": env}}})
    )
    return path


def _security(root: Path, *args: str) -> Any:
    return CliRunner().invoke(cli, ["harness-security", str(root), *args])


# --- provider mapping --------------------------------------------------------


class TestProviderMapping:
    @pytest.mark.parametrize("kind", sorted(GITHUB_TOKENS))
    def test_github_formats_go_to_github(self, kind: str) -> None:
        token = GITHUB_TOKENS[kind]
        fake = FakeHttp(200)
        [(provider, found)] = find_secrets(f"TOKEN={token}")
        assert found == token
        SecretVerifier(fake).verify(provider, found)
        [(url, headers)] = fake.calls
        assert url == "https://api.github.com/user"
        assert headers["Authorization"] == f"Bearer {token}"

    def test_anthropic_key_goes_to_anthropic(self) -> None:
        fake = FakeHttp(200)
        [(provider, found)] = find_secrets(ANTHROPIC_KEY)
        assert provider.name == "anthropic"
        SecretVerifier(fake).verify(provider, found)
        [(url, headers)] = fake.calls
        assert url == "https://api.anthropic.com/v1/models"
        assert headers["x-api-key"] == ANTHROPIC_KEY
        assert headers["anthropic-version"] == "2023-06-01"
        assert "Authorization" not in headers

    @pytest.mark.parametrize("key", [OPENAI_PROJECT_KEY, OPENAI_LEGACY_KEY])
    def test_openai_key_goes_to_openai(self, key: str) -> None:
        fake = FakeHttp(200)
        [(provider, found)] = find_secrets(key)
        assert provider.name == "openai"
        SecretVerifier(fake).verify(provider, found)
        [(url, headers)] = fake.calls
        assert url == "https://api.openai.com/v1/models"
        assert headers["Authorization"] == f"Bearer {key}"

    def test_anthropic_key_never_matches_openai(self) -> None:
        assert [p.name for p, _ in find_secrets(ANTHROPIC_KEY)] == ["anthropic"]

    @pytest.mark.parametrize(
        "value",
        [AMBIGUOUS_SK_KEY, "tok_demo_4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c", "ghp_short", "AKIA1234"],
    )
    def test_ambiguous_or_unsupported_formats_match_no_provider(self, value: str) -> None:
        assert find_secrets(value) == []

    def test_each_secret_only_sent_to_its_issuer(self) -> None:
        fake = FakeHttp(200)
        verifier = SecretVerifier(fake)
        for provider, token in find_secrets(" ".join(ALL_SECRETS)):
            verifier.verify(provider, token)
        assert len(fake.calls) == len(ALL_SECRETS)
        for url, headers in fake.calls:
            sent = [s for s in ALL_SECRETS if any(s in v for v in headers.values())]
            assert len(sent) == 1
            secret = sent[0]
            if secret.startswith(("gh", "github_pat_")):
                assert url.startswith("https://api.github.com/")
            elif secret.startswith("sk-ant-"):
                assert url.startswith("https://api.anthropic.com/")
            else:
                assert url.startswith("https://api.openai.com/")


# --- states -------------------------------------------------------------------


class TestStates:
    def _verify(self, answer: int | BaseException) -> secret_verify.Verification:
        [(provider, token)] = find_secrets(GITHUB_TOKENS["ghp"])
        return SecretVerifier(FakeHttp(answer)).verify(provider, token)

    @pytest.mark.parametrize("status", [200, 204])
    def test_2xx_is_verified(self, status: int) -> None:
        assert self._verify(status).state == VERIFIED

    @pytest.mark.parametrize("status", [401, 403])
    def test_401_403_is_rejected(self, status: int) -> None:
        v = self._verify(status)
        assert v.state == REJECTED
        assert v.reason == f"HTTP {status}"

    @pytest.mark.parametrize("status", [302, 404, 429, 500, 503])
    def test_other_status_is_unknown(self, status: int) -> None:
        assert self._verify(status).state == UNKNOWN

    def test_timeout_is_unknown(self) -> None:
        v = self._verify(TimeoutError("timed out"))
        assert (v.state, v.reason) == (UNKNOWN, "timeout")

    def test_wrapped_timeout_is_unknown(self) -> None:
        v = self._verify(urllib.error.URLError(TimeoutError("timed out")))
        assert (v.state, v.reason) == (UNKNOWN, "timeout")

    def test_network_error_is_unknown(self) -> None:
        v = self._verify(urllib.error.URLError(OSError("Name or service not known")))
        assert v.state == UNKNOWN
        assert v.reason.startswith("network error")

    def test_string_network_error_keeps_its_text(self) -> None:
        v = self._verify(urllib.error.URLError("Connection refused"))
        assert (v.state, v.reason) == (UNKNOWN, "network error: Connection refused")

    def test_check_limit_leaves_the_rest_unknown(self) -> None:
        fake = FakeHttp(200)
        verifier = SecretVerifier(fake, max_checks=1)
        results = [verifier.verify(p, t) for p, t in find_secrets(" ".join(ALL_SECRETS))]
        assert len(fake.calls) == 1
        assert results[0].state == VERIFIED
        assert all(r.state == UNKNOWN for r in results[1:])


class TestHttpGet:
    def test_request_shape_and_no_redirect(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict[str, Any] = {}

        class FakeResponse:
            status = 200

            def __enter__(self) -> FakeResponse:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        class FakeOpener:
            def open(self, req: urllib.request.Request, timeout: float) -> FakeResponse:
                seen["req"], seen["timeout"] = req, timeout
                return FakeResponse()

        def fake_build_opener(*handlers: Any) -> FakeOpener:
            seen["handlers"] = handlers
            return FakeOpener()

        monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
        status = secret_verify._http_get("https://api.github.com/user", {"X-Test": "1"})
        assert status == 200
        req = seen["req"]
        assert req.get_method() == "GET"
        assert req.full_url == "https://api.github.com/user"
        assert seen["timeout"] <= 10
        assert any(h is secret_verify._NoRedirect for h in seen["handlers"])

    def test_redirect_is_refused(self) -> None:
        handler = secret_verify._NoRedirect()
        req = urllib.request.Request("https://api.github.com/user")
        assert handler.redirect_request(req, None, 302, "Found", {}, "https://evil.test/") is None


# --- findings, dedupe, output ---------------------------------------------------


class TestCli:
    def test_mcp_secret_verified_in_terminal(self, tmp_path: Path, fake_http: FakeHttp) -> None:
        _write_mcp(tmp_path, {"GITHUB_TOKEN": GITHUB_TOKENS["ghp"]})
        result = _security(tmp_path, "--verify-secrets")
        assert "[verified: live github key]" in result.output
        assert "LIVE SECRETS" in result.output
        assert "1 verified (live)" in result.output
        assert len(fake_http.calls) == 1

    def test_rejected_and_unknown_labels(self, tmp_path: Path, fake_http: FakeHttp) -> None:
        fake_http.answer = 401
        _write_mcp(
            tmp_path,
            {
                "GITHUB_TOKEN": GITHUB_TOKENS["ghp"],
                "OTHER_TOKEN": "tok_" + "9fK2mQ7xL4pZ8vR1nB6wT3yH5jD0cG",
            },
        )
        result = _security(tmp_path, "--verify-secrets")
        assert "[rejected: github, HTTP 401]" in result.output
        assert "[unknown: unsupported format]" in result.output
        assert "LIVE SECRETS" not in result.output

    def test_verified_policy_finding_becomes_error(
        self, tmp_path: Path, fake_http: FakeHttp
    ) -> None:
        settings = tmp_path / ".claude" / "settings.json"
        settings.parent.mkdir()
        settings.write_text(json.dumps({"env": {"ANTHROPIC_API_KEY": ANTHROPIC_KEY}}))
        data = json.loads(_security(tmp_path, "--verify-secrets", "--format", "json").output)
        details = [d for f in data["findings"] for d in f["details"]]
        [finding] = [d for d in details if d["rule"] == "hooks/env-credential-override"]
        assert finding["verification"] == {
            "state": "verified",
            "provider": "anthropic",
            "reason": "live key",
        }
        assert finding["severity"] == "error"
        assert fake_http.calls[0][0] == "https://api.anthropic.com/v1/models"

    def test_credential_file_contents_checked(self, tmp_path: Path, fake_http: FakeHttp) -> None:
        skill = tmp_path / ".claude" / "skills" / "deploy"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: deploy\ndescription: Deploy it.\n---\nBody\n")
        (skill / ".env").write_text(f"OPENAI_API_KEY={OPENAI_PROJECT_KEY}\n")
        data = json.loads(_security(tmp_path, "--verify-secrets", "--format", "json").output)
        details = [d for f in data["findings"] for d in f["details"]]
        [finding] = [d for d in details if d["rule"] == "security/credential-file-present"]
        assert finding["verification"]["state"] == "verified"
        assert finding["verification"]["provider"] == "openai"
        assert data["secret_verification"] == {"verified": 1, "rejected": 0, "unknown": 0}

    def test_identical_secret_checked_once(self, tmp_path: Path, fake_http: FakeHttp) -> None:
        token = GITHUB_TOKENS["ghp"]
        path = tmp_path / ".mcp.json"
        path.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "a": {"command": "node", "env": {"GITHUB_TOKEN": token}},
                        "b": {"command": "node", "env": {"GH_TOKEN": token}},
                    }
                }
            )
        )
        result = _security(tmp_path, "--verify-secrets")
        assert result.output.count("[verified: live github key]") == 2
        assert len(fake_http.calls) == 1

    @pytest.mark.parametrize("fmt", ["terminal", "json", "sarif"])
    def test_secret_never_in_output(self, tmp_path: Path, fake_http: FakeHttp, fmt: str) -> None:
        env = {f"KEY_{i}_TOKEN": s for i, s in enumerate(ALL_SECRETS)}
        _write_mcp(tmp_path, env)
        result = _security(tmp_path, "--verify-secrets", "--format", fmt)
        assert result.exit_code == 0
        assert "verified" in result.output
        for secret in ALL_SECRETS:
            assert secret not in result.output
            assert secret[12:] not in result.output
        if fmt != "terminal":
            json.loads(result.output)

    def test_sarif_has_verification_property(self, tmp_path: Path, fake_http: FakeHttp) -> None:
        _write_mcp(tmp_path, {"GITHUB_TOKEN": GITHUB_TOKENS["gho"]})
        sarif = json.loads(_security(tmp_path, "--verify-secrets", "--format", "sarif").output)
        results = sarif["runs"][0]["results"]
        [r] = [r for r in results if r["ruleId"] == "mcp/no-plaintext-secrets"]
        assert r["properties"]["verification"]["state"] == "verified"
        assert r["level"] == "error"

    def test_help_names_each_destination(self) -> None:
        out = CliRunner().invoke(cli, ["harness-security", "--help"]).output
        assert "--verify-secrets" in out
        for host in ("api.github.com", "api.anthropic.com", "api.openai.com"):
            assert host in out


class TestOptIn:
    def test_without_flag_no_request_and_output_unchanged(
        self, tmp_path: Path, fake_http: FakeHttp
    ) -> None:
        _write_mcp(tmp_path, {"GITHUB_TOKEN": GITHUB_TOKENS["ghp"]})
        terminal = _security(tmp_path).output
        data = json.loads(_security(tmp_path, "--format", "json").output)
        sarif = _security(tmp_path, "--format", "sarif").output
        assert fake_http.calls == []
        assert "Secret verification" not in terminal
        assert "verified" not in terminal
        assert "secret_verification" not in data
        assert all("verification" not in d for f in data["findings"] for d in f["details"])
        assert '"verification"' not in sarif

    @pytest.mark.parametrize(
        "args",
        [
            ["harness-lint", "--all"],
            ["harness-gate"],
            ["harness-autonomy"],
        ],
    )
    def test_other_commands_never_verify(
        self, tmp_path: Path, fake_http: FakeHttp, args: list[str]
    ) -> None:
        _write_mcp(tmp_path, {"GITHUB_TOKEN": GITHUB_TOKENS["ghp"]})
        CliRunner().invoke(cli, [args[0], str(tmp_path), *args[1:]])
        assert fake_http.calls == []

    def test_other_commands_reject_the_flag(self, tmp_path: Path) -> None:
        for command in ("harness-lint", "harness-gate", "harness-autonomy"):
            result = CliRunner().invoke(cli, [command, str(tmp_path), "--verify-secrets"])
            assert result.exit_code != 0


def test_demo_secrets_stay_unknown(fake_http: FakeHttp) -> None:
    demo = Path(__file__).resolve().parent.parent / "demo" / "setups" / "04-leaky-skill"
    data = json.loads(_security(demo, "--verify-secrets", "--format", "json").output)
    counts = data["secret_verification"]
    assert counts["verified"] == counts["rejected"] == 0
    assert counts["unknown"] >= 1
    assert fake_http.calls == []


def test_tag_wording() -> None:
    assert verification_tag(None) == ""
    assert verification_tag({"state": "unknown", "reason": "unsupported format"}) == (
        "[unknown: unsupported format]"
    )
    assert verification_tag({"state": "verified", "provider": "github", "reason": "live key"}) == (
        "[verified: live github key]"
    )


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ([REJECTED, VERIFIED], VERIFIED),
        ([UNKNOWN, VERIFIED], VERIFIED),
        ([REJECTED, UNKNOWN], UNKNOWN),
        ([REJECTED, REJECTED], REJECTED),
        ([UNKNOWN], UNKNOWN),
    ],
)
def test_combine_prefers_live_then_unknown(states: list[str], expected: str) -> None:
    """A finding with several secrets is live if any is, rejected only if all are."""
    combined = _combine([Verification(s, "github", "r") for s in states])
    assert combined.state == expected
