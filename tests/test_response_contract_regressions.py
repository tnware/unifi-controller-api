import json
import logging
from typing import Any, cast

import pytest
import requests

from unifi_controller_api import UnifiController
from unifi_controller_api.exceptions import UnifiAPIError, UnifiAuthenticationError


V2_METHODS = [
    "get_active_clients_v2",
    "get_offline_clients_v2",
    "get_fingerprint_devices_v2",
]


def response_with(payload):
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps(payload).encode("utf-8")
    response.headers["Content-Type"] = "application/json"
    return response


def v2_controller(monkeypatch, response):
    controller = UnifiController.__new__(UnifiController)
    controller.controller_url = "https://controller.example/proxy/network"
    calls = []

    def get(url):
        calls.append(url)
        return response

    monkeypatch.setattr(controller, "invoke_get_rest_api_call", get)
    return controller, calls


@pytest.mark.parametrize("method", V2_METHODS)
@pytest.mark.parametrize("include_data", [False, True])
def test_v2_helpers_raise_application_errors_with_response_context(
    monkeypatch, method, include_data
):
    payload: dict[str, Any] = {"meta": {"rc": "error", "msg": "api.err.PermissionDenied"}}
    if include_data:
        payload["data"] = []
    response = response_with(payload)
    controller, calls = v2_controller(monkeypatch, response)

    with pytest.raises(UnifiAPIError, match="api.err.PermissionDenied") as caught:
        getattr(controller, method)("default")

    error = caught.value
    assert error.method == "GET"
    assert error.url == calls[0]
    assert error.status_code == 200
    assert error.response_json == payload
    assert len(calls) == 1


@pytest.mark.parametrize("method", V2_METHODS)
@pytest.mark.parametrize(
    "payload",
    [
        [],
        [{"name": "example", "future_field": {"nested": [1, 2]}}],
        {"future_field": {"nested": [1, 2]}},
        {"meta": {"rc": "ok"}, "data": []},
        {"meta": "opaque controller field", "data": []},
        None,
    ],
)
def test_v2_helpers_preserve_existing_success_shapes_and_unknown_fields(
    monkeypatch, method, payload
):
    controller, calls = v2_controller(monkeypatch, response_with(payload))

    result = getattr(controller, method)("default")

    assert result == (payload if isinstance(payload, list) else [payload])
    assert len(calls) == 1


@pytest.mark.parametrize("method", V2_METHODS)
def test_v2_helpers_keep_malformed_json_as_data_error(monkeypatch, method):
    from unifi_controller_api.exceptions import UnifiDataError

    response = response_with(None)
    response._content = b"not-json"
    controller, _ = v2_controller(monkeypatch, response)

    with pytest.raises(UnifiDataError, match="Failed to parse V2 API response"):
        getattr(controller, method)("default")


@pytest.mark.parametrize("shape", ["object", "list", "string", "null"])
def test_unknown_authentication_payload_does_not_enter_logs_or_error(
    monkeypatch, caplog, shape
):
    # Synthetic runtime values, never a live credential or controller response.
    password = "synthetic-password-canary-319c"
    token = "synthetic-token-canary-b951"
    payload: Any = {
        "password": password,
        "unexpected": {"access_token": token},
    }
    if shape == "list":
        payload = [payload]
    elif shape == "string":
        payload = password + token
    elif shape == "null":
        payload = None

    class Session:
        def post(self, url, **kwargs):
            assert kwargs["json"]["password"] == password
            return response_with(payload)

    monkeypatch.setattr("unifi_controller_api.api_client.requests.Session", Session)
    with caplog.at_level(logging.DEBUG, logger="unifi_controller_api.api_client"):
        with pytest.raises(UnifiAuthenticationError, match="Unknown authentication response format") as caught:
            UnifiController("https://controller.example", "example-user", password)

    assert "Unknown authentication response format" in caplog.text
    for secret in [password, token]:
        assert secret not in caplog.text
        assert secret not in str(caught.value)


@pytest.mark.parametrize("payload", [{"meta": {"rc": "ok"}}, {"isSuperAdmin": False, "roles": []}])
def test_existing_authentication_success_formats_remain_supported(monkeypatch, payload):
    calls = []

    class Session:
        def post(self, url, **kwargs):
            calls.append((url, kwargs))
            return response_with(payload)

    monkeypatch.setattr("unifi_controller_api.api_client.requests.Session", Session)
    unifi_os = "roles" in payload
    controller = UnifiController(
        "https://controller.example", "example-user", "synthetic-password", is_udm_pro=unifi_os
    )
    assert len(calls) == 1
    assert calls[0][0] == (
        "https://controller.example/api/auth/login" if unifi_os
        else "https://controller.example/api/login"
    )
    assert controller.controller_url == (
        "https://controller.example/proxy/network" if unifi_os else "https://controller.example"
    )


@pytest.mark.parametrize("meta", [None, "opaque", []])
def test_legacy_malformed_metadata_remains_a_data_error(meta):
    from unifi_controller_api.exceptions import UnifiDataError

    controller = UnifiController.__new__(UnifiController)
    with pytest.raises(UnifiDataError):
        controller._process_api_response(response_with({"meta": meta, "data": []}), "/api/test")


def test_legacy_application_error_without_data_retains_post_method():
    controller = UnifiController.__new__(UnifiController)
    payload = {"meta": {"rc": "error", "msg": "api.err.Invalid"}}
    with pytest.raises(UnifiAPIError) as caught:
        controller._process_api_response(
            cast(Any, response_with(payload)), "/api/test", method="POST"
        )
    assert caught.value.method == "POST"
    assert caught.value.response_json == payload
