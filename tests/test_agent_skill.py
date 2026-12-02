"""Exercise the shipped agent example through the real SDK, without a controller."""

import importlib.util
import io
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/unifi-controller-api"
EXAMPLE = SKILL / "scripts/read_only_inventory.py"
SPEC = importlib.util.spec_from_file_location("skill_inventory", EXAMPLE)
assert SPEC is not None and SPEC.loader is not None
example = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(example)
ORIGIN = "https://controller.example.com"


def response(request, payload=None, status=200, headers=None):
    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(payload).encode()
    result.headers.update(headers or {})
    result.request = request
    result.url = request.url
    return result


@pytest.fixture
def controller(monkeypatch):
    seen = []
    state = {"sites": [{"name": "selected-site"}], "devices": [
        {"mac": "00:00:00:00:00:01", "model": "FUTURE-UNKNOWN", "name": "private-device"}],
        "login_status": 200, "read_status": 200}

    def send(adapter, request, **kwargs):
        seen.append((request, kwargs))
        if request.method == "POST" and request.url.endswith(("/api/auth/login", "/api/login")):
            return response(request, state.get("login_payload", {"meta": {"rc": "ok"}}),
                            state["login_status"], state.get("headers"))
        if request.url.endswith("/api/self/sites"):
            return response(request, state.get("site_payload", {"meta": {"rc": "ok"},
                            "data": state["sites"]}), state["read_status"])
        if "/stat/device-basic" in request.url:
            rows = state["devices"]
            if state.get("mismatch") and len(seen) == 4:
                rows = [{"mac": "00:00:00:00:00:02"}]
            return response(request, {"meta": {"rc": "ok"}, "data": rows})
        pytest.fail("Unexpected request escaped the guard")

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return state, seen


@pytest.mark.parametrize("mode,prefix,login", [
    ("unifi-os", "/proxy/network", "/api/auth/login"), ("legacy", "", "/api/login")])
def test_real_sdk_flow_is_bounded_verified_and_private(controller, mode, prefix, login):
    _, seen = controller
    result = example.run_inventory(ORIGIN, mode, None, "synthetic-user", "synthetic-password")
    assert result["ok"] and result["device_count"] == 1 and result["typed_identity_match"]
    assert result["configuration_writes"] == 0
    assert result["login_requests"] == 1 and result["get_requests"] == 3
    assert [(r.method, r.url) for r, _ in seen] == [
        ("POST", ORIGIN + login), ("GET", ORIGIN + prefix + "/api/self/sites"),
        ("GET", ORIGIN + prefix + "/api/s/selected-site/stat/device-basic"),
        ("GET", ORIGIN + prefix + "/api/s/selected-site/stat/device-basic")]
    assert all(k["timeout"] == 10 and k["verify"] is True for _, k in seen)
    assert "private-device" not in json.dumps(result) and "00:00:00" not in json.dumps(result)


def test_approved_private_ca_and_no_ambient_proxy(controller, monkeypatch, tmp_path):
    _, seen = controller
    monkeypatch.setenv("HTTPS_PROXY", "https://not-approved.example.com")
    bundle = tmp_path / "ca.pem"
    bundle.write_text("synthetic adapter fixture; not a real certificate")
    example.run_inventory(ORIGIN, "unifi-os", None, "u", "p", timeout=7, verify=str(bundle))
    assert all(k["verify"] == str(bundle) and k["timeout"] == 7 and not k["proxies"] for _, k in seen)


@pytest.mark.parametrize("sites,site,ok", [([], None, False),
    ([{"name": "one"}, {"name": "two"}], None, False),
    ([{"name": "one"}], "missing", False),
    ([{"name": "one"}, {"name": "two"}], "two", True)])
def test_site_selection_never_guesses(controller, sites, site, ok):
    state, seen = controller
    state["sites"] = sites
    if ok:
        assert example.run_inventory(ORIGIN, "unifi-os", site, "u", "p")["ok"]
        assert seen[-1][0].url.endswith("/api/s/two/stat/device-basic")
    else:
        with pytest.raises(example.ScopeError):
            example.run_inventory(ORIGIN, "unifi-os", site, "u", "p")
        assert len(seen) == 2


@pytest.mark.parametrize("url", ["http://controller.example.com", ORIGIN + "/proxy/network",
    "https://user:password@controller.example.com", ORIGIN + "?token=secret", ORIGIN + "#fragment",
    "https://controller.example.com:99999"])
def test_origin_validation_precedes_authentication(controller, url):
    with pytest.raises((example.InputError, ValueError)):
        example.run_inventory(url, "unifi-os", None, "u", "p")
    assert not controller[1]


@pytest.mark.parametrize("site", ["../other", "default/commands", "encoded%2fsite", "", "x" * 65])
def test_site_tokens_are_rejected_not_repaired(controller, site):
    with pytest.raises(example.ScopeError):
        example.run_inventory(ORIGIN, "unifi-os", site, "u", "p")
    assert not controller[1]


@pytest.mark.parametrize("timeout", [0, -1, 121, float("inf"), float("nan")])
def test_invalid_timeouts_fail_before_network(controller, timeout):
    with pytest.raises(example.InputError):
        example.run_inventory(ORIGIN, "unifi-os", None, "u", "p", timeout=timeout)
    assert not controller[1]


def test_tls_cannot_be_disabled(controller):
    with pytest.raises(example.InputError):
        example.run_inventory(ORIGIN, "unifi-os", None, "u", "p", verify=False)
    assert not controller[1]


@pytest.mark.parametrize("method,url", [("PUT", ORIGIN + "/api/self/sites"),
    ("POST", ORIGIN + "/proxy/network/api/s/selected-site/cmd/devmgr"),
    ("DELETE", ORIGIN + "/api/self/sites"), ("GET", "https://elsewhere.example.com/api/self/sites"),
    ("GET", ORIGIN + "/proxy/network/api/self/sites?extra=1"),
    ("GET", ORIGIN + "/proxy/network/api/s/other/stat/device-basic")])
def test_transport_rejects_unexpected_request_before_send(controller, method, url):
    session = example.InventorySession(ORIGIN, "unifi-os", 10, True)
    with pytest.raises(example.SafetyError):
        session.send(requests.Request(method, url).prepare())
    session.close()
    assert not controller[1]


@pytest.mark.parametrize("location", [ORIGIN + "/api/auth/login", "https://elsewhere.example.com/login"])
def test_even_same_origin_redirects_cannot_forward_credentials(controller, location):
    state, seen = controller
    state.update(login_status=302, headers={"Location": location})
    with pytest.raises(example.SafetyError):
        example.run_inventory(ORIGIN, "unifi-os", None, "u", "p")
    assert len(seen) == 1


def test_request_budgets_are_enforced(controller):
    session = example.InventorySession(ORIGIN, "unifi-os", 10, True)
    session.post(ORIGIN + "/api/auth/login")
    with pytest.raises(example.SafetyError):
        session.post(ORIGIN + "/api/auth/login")
    for _ in range(3):
        session.get(ORIGIN + "/proxy/network/api/self/sites")
    with pytest.raises(example.SafetyError):
        session.get(ORIGIN + "/proxy/network/api/self/sites")
    session.close()
    assert len(controller[1]) == 4


@pytest.mark.parametrize("status", [401, 403])
def test_denied_reads_are_not_empty_success_or_reauthentication(controller, status):
    state, seen = controller
    state["read_status"] = status
    with pytest.raises(example.UnifiAPIError):
        example.run_inventory(ORIGIN, "unifi-os", None, "u", "p")
    assert len(seen) == 2


def test_http_200_application_error_is_not_data(controller):
    state, seen = controller
    state["site_payload"] = {"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}
    with pytest.raises(example.VerificationError):
        example.run_inventory(ORIGIN, "unifi-os", None, "u", "p")
    assert len(seen) == 2


def test_empty_success_is_valid_but_raw_typed_mismatch_is_not(controller):
    state, _ = controller
    state["devices"] = []
    assert example.run_inventory(ORIGIN, "unifi-os", None, "u", "p")["device_count"] == 0
    state["devices"] = [{"mac": "00:00:00:00:00:01"}]
    # The fixture's mismatch counter is per operation.
    controller[1].clear()
    state["mismatch"] = True
    with pytest.raises(example.VerificationError):
        example.run_inventory(ORIGIN, "unifi-os", None, "u", "p")


@pytest.mark.parametrize("kind", ["unknown_auth", "http_auth", "application_error", "transport", "success"])
def test_cli_does_not_reflect_synthetic_credentials_or_private_payloads(controller, monkeypatch, capsys, kind):
    state, _ = controller
    canary = "synthetic-private-" + secrets.token_hex(16)
    state["devices"][0]["name"] = canary
    if kind == "unknown_auth":
        state["login_payload"] = {"unrecognized": canary}
    elif kind == "http_auth":
        state.update(login_status=401, login_payload={"message": canary})
    elif kind == "application_error":
        state["site_payload"] = {"meta": {"rc": "error", "msg": canary}}
    elif kind == "transport":
        def fail(*args, **kwargs):
            raise requests.exceptions.ConnectionError(canary)
        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", fail)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"username": canary, "password": canary})))
    code = example.main(["--url", ORIGIN, "--mode", "unifi-os", "--credentials-stdin"])
    captured = capsys.readouterr()
    assert canary not in captured.out + captured.err
    assert "Traceback" not in captured.err
    assert code == (0 if kind == "success" else 1)
    result = json.loads(captured.out if code == 0 else captured.err)
    assert result["ok"] is (code == 0)


@pytest.mark.parametrize("payload", ['{}', '[]', '{"username": "u", "password": ""}', '{not json', 'x' * 65537])
def test_invalid_secret_handoffs_never_connect(controller, payload):
    with pytest.raises(example.InputError):
        example.credentials(io.StringIO(payload), True)
    assert not controller[1]


def test_preflight_and_bad_configuration_need_no_secrets_or_network(controller, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("must not be consumed"))
    assert example.main(["--check-install"]) == 0
    assert json.loads(capsys.readouterr().out)["package"] == "unifi-controller-api"
    assert example.main(["--url", "http://invalid", "--mode", "unifi-os"]) == 1
    assert json.loads(capsys.readouterr().err)["ok"] is False
    assert not controller[1]


def test_cli_preflight_runs_as_a_script_outside_checkout(tmp_path):
    result = subprocess.run([sys.executable, "-I", str(EXAMPLE), "--check-install"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["package"] == "unifi-controller-api"


def test_skill_frontmatter_relative_resources_and_readme_prompt():
    text = (SKILL / "SKILL.md").read_text()
    frontmatter = re.match(r"\A---\n(.*?)\n---\n", text, re.S)
    assert frontmatter is not None
    assert "name: " + SKILL.name in frontmatter.group(1)
    assert "description:" in frontmatter.group(1) and "license: MIT" in frontmatter.group(1)
    for document in [SKILL / "SKILL.md", *sorted((SKILL / "references").glob("*.md"))]:
        for target in re.findall(r"\]\(([^)]+)\)", document.read_text()):
            if not target.startswith(("https://", "http://", "#")):
                assert (document.parent / target.split("#")[0]).is_file(), (document, target)
    readme = (ROOT / "README.md").read_text()
    prompt = re.search(r"```text\n(.*?)\n```", readme, re.S)
    assert prompt is not None
    assert "/skills/unifi-controller-api/SKILL.md" in prompt.group(1)
    assert "TLS verification enabled" in prompt.group(1)
    assert "without separate approval" in prompt.group(1)
    assert "never ask me to paste passwords into chat" in prompt.group(1)
