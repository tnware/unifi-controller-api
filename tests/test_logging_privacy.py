"""SDK logs must not carry controller records, request values or controller-reflected text.

The sweep calls every public UnifiController method against a fake session, with
synthetic secrets in the controller's responses and in every free-form argument,
and checks that none of them reaches the log output at any level. Exceptions
raised to callers keep the full controller details.
"""

import inspect
import json
import logging
import secrets
from typing import Any, Dict, List
from unittest import mock

import pytest
import requests

from unifi_controller_api import UnifiController
from unifi_controller_api.exceptions import UnifiAPIError, UnifiAuthenticationError

CANARY = "canary-" + secrets.token_hex(8)
ORIGIN = "https://controller.example"

# Methods that never reach the controller.
LOCAL_ONLY = {"authenticate", "normalize_mac", "load_device_models", "generate_device_report"}

# Identifiers name the request target and are logged by design. Every other
# value a caller passes is request content and must stay out of the logs.
IDENTIFIERS: Dict[str, Any] = {
    "site_name": "default",
    "current_site": "default",
    "target_site_id": "5f0000000000000000000001",
    "mac": "f4:e2:c6:00:00:01",
    "ap_mac": "f4:e2:c6:00:00:02",
    "device_mac": "00:00:5e:00:53:01",
    "switch_mac": "f4:e2:c6:00:00:03",
    "macs": ["f4:e2:c6:00:00:01"],
    "client_id": "5f0000000000000000000002",
    "device_id": "5f0000000000000000000003",
    "group_id": "5f0000000000000000000004",
    "user_group_id": "5f0000000000000000000005",
    "network_id": "5f0000000000000000000006",
    "wlan_id": "5f0000000000000000000007",
    "route_id": "5f0000000000000000000008",
    "firewall_rule_id": "5f0000000000000000000009",
    "rule_id": "5f0000000000000000000010",
    "rule_ids": ["5f0000000000000000000010"],
    "policy_id": "5f0000000000000000000011",
    "profile_id": "5f0000000000000000000012",
    "option_id": "5f0000000000000000000013",
    "record_id": "11111111-2222-4333-8444-555555555555",
    "url": ORIGIN + "/api/self",
    # request()/request_json(): a real verb and path, so the sweep reaches the transport.
    "method": "GET",
    "path": "/api/self",
    "fingerprint_source": 0,
    "port_index": 1,
}
NON_TEXT: Dict[str, Any] = {
    "include_health": False,
    "minutes": 60,
    "use_fixed_ip": True,
    "channel": 36,
    "ht": 80,
    "tx_power": 10,
    "sites": [{"name": "default", "desc": "Default"}],
}
# Methods that validate an argument locally get a valid value for it, so the
# sweep reaches the controller; their free-form arguments still carry the canary.
VALID_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "set_site_snmp_settings": {
        "payload": {"key": "snmp", "enabled": True, "community": CANARY, "enabledV3": False},
    },
    "create_dhcp_reservation": {"fixed_ip": "192.0.2.50", "name": CANARY},
}
# A controller record that carries secrets and lacks the fields most models require.
RECORD = {"name": CANARY, "desc": CANARY, "x_passphrase": CANARY, "msg": CANARY, "unexpected": CANARY}


def make_response(url: str, status: int, body: Any, reason: str = "OK") -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.reason = reason
    response.url = url
    response._content = (body if isinstance(body, str) else json.dumps(body)).encode("utf-8")
    response.headers["Content-Type"] = "application/json"
    return response


class FakeSession:
    """Answers every request according to one scenario."""

    def __init__(self, mode: str):
        self.mode = mode
        self.calls = 0
        self.cookies = requests.cookies.RequestsCookieJar()

    def _respond(self, url: str) -> requests.Response:
        self.calls += 1
        if self.mode == "transport":
            raise requests.ConnectionError(f"connection reset while talking to {CANARY}")
        if self.mode == "http_error":
            body = {"meta": {"rc": "error", "msg": CANARY}, "data": [{"detail": CANARY}]}
            return make_response(url, 400, body, reason=f"Bad Request {CANARY}")
        if self.mode == "error_envelope":
            return make_response(url, 200, {"meta": {"rc": "error", "msg": CANARY}, "data": []})
        if self.mode == "not_json":
            return make_response(url, 200, f"<html>{CANARY}</html>")
        return make_response(url, 200, {"meta": {"rc": "ok"}, "data": [dict(RECORD)]})

    def get(self, url, **kwargs):
        return self._respond(url)

    def post(self, url, **kwargs):
        return self._respond(url)

    def request(self, method, url, **kwargs):
        return self._respond(url)


def make_controller(mode: str) -> UnifiController:
    with mock.patch.object(UnifiController, "authenticate"):
        controller = UnifiController(ORIGIN, "user", "password", auth_retry_enabled=False)
    controller.session = FakeSession(mode)  # type: ignore[assignment]
    return controller


def public_methods() -> List[str]:
    return sorted(
        name
        for name, member in inspect.getmembers(UnifiController, inspect.isfunction)
        if not name.startswith("_") and name not in LOCAL_ONLY
    )


def arguments_for(name: str) -> Dict[str, Any]:
    """Required arguments, with synthetic secrets in every free-form value."""
    kwargs: Dict[str, Any] = {}
    for param in list(inspect.signature(getattr(UnifiController, name)).parameters.values())[1:]:
        if param.name == "raw":
            kwargs["raw"] = False  # exercise typed mapping where a method offers it
        if param.default is not inspect.Parameter.empty or param.kind in (param.VAR_KEYWORD, param.VAR_POSITIONAL):
            continue
        annotation = str(param.annotation)
        if param.name in IDENTIFIERS:
            kwargs[param.name] = IDENTIFIERS[param.name]
        elif param.name in NON_TEXT:
            kwargs[param.name] = NON_TEXT[param.name]
        elif "Dict" in annotation or "dict" in annotation or param.name.endswith(("payload", "_data")):
            kwargs[param.name] = {"name": CANARY, "x_passphrase": CANARY}
        elif "List" in annotation or "list" in annotation:
            kwargs[param.name] = [CANARY]
        elif annotation in ("<class 'int'>", "int"):
            kwargs[param.name] = 1
        elif annotation in ("<class 'bool'>", "bool"):
            kwargs[param.name] = True
        else:
            kwargs[param.name] = CANARY
    kwargs.update(VALID_ARGUMENTS.get(name, {}))
    return kwargs


@pytest.mark.parametrize("name", sorted(VALID_ARGUMENTS))
def test_methods_with_validated_arguments_reach_the_controller(name):
    controller = make_controller("records")
    getattr(controller, name)(**arguments_for(name))
    assert controller.session.calls == 1


@pytest.mark.parametrize("mode", ["records", "http_error", "error_envelope", "not_json", "transport"])
def test_no_log_line_carries_controller_data_or_request_values(mode, caplog):
    controller = make_controller(mode)

    with caplog.at_level(logging.DEBUG, logger="unifi_controller_api"):
        for name in public_methods():
            try:
                getattr(controller, name)(**arguments_for(name))
            except Exception:
                # Failures are expected in most modes; only the logs are under test.
                pass

    assert controller.session.calls >= 90, "the sweep should reach the controller from almost every method"
    leaked = [f"{record.levelname} {record.getMessage()}" for record in caplog.records if CANARY in record.getMessage()]
    assert leaked == []
    assert CANARY not in caplog.text


@pytest.mark.parametrize("mode", ["http_error", "error_envelope"])
def test_callers_still_receive_the_controller_error_details(mode, caplog):
    controller = make_controller(mode)

    with caplog.at_level(logging.DEBUG, logger="unifi_controller_api"):
        with pytest.raises(UnifiAPIError) as caught:
            controller.get_unifi_site_device("default")

    error = caught.value
    assert error.response_json["meta"]["msg"] == CANARY
    assert CANARY in str(error)
    assert error.status_code == (400 if mode == "http_error" else 200)
    assert CANARY not in caplog.text


def test_unmapped_records_are_logged_by_model_and_missing_fields_only(caplog):
    controller = make_controller("records")

    with caplog.at_level(logging.DEBUG, logger="unifi_controller_api"):
        wlans = controller.get_unifi_site_wlanconf("default", raw=False)

    assert wlans == []  # still skipped, as before
    errors = [record.getMessage() for record in caplog.records if record.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "UnifiWlanConf" in errors[0]
    assert "missing required fields" in errors[0] and "enabled" in errors[0]
    assert "x_passphrase" in caplog.text  # field names reach DEBUG ...
    assert CANARY not in caplog.text  # ... their values never do


@pytest.mark.parametrize(
    "outcome",
    [
        {"code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS", "message": CANARY},
        requests.ConnectionError(f"connection reset while talking to {CANARY}"),
    ],
)
def test_sign_in_failures_log_neither_credentials_nor_controller_messages(monkeypatch, caplog, outcome):
    password = "password-" + secrets.token_hex(8)

    class SignInSession(FakeSession):
        def post(self, url, **kwargs):
            if isinstance(outcome, Exception):
                raise outcome
            return make_response(url, 200, outcome)

    monkeypatch.setattr("unifi_controller_api.api_client.requests.Session", lambda: SignInSession("records"))

    with caplog.at_level(logging.DEBUG, logger="unifi_controller_api"):
        with pytest.raises(UnifiAuthenticationError) as caught:
            UnifiController(ORIGIN, "user", password, is_udm_pro=True)

    assert CANARY in str(caught.value)  # the caller still sees why
    assert CANARY not in caplog.text
    assert password not in caplog.text
