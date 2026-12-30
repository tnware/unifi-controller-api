"""Site-wide SNMP configuration through the existing authenticated transport."""

import base64
from copy import deepcopy
import json

import pytest

from test_modern_network_resources import ORIGIN, controller, response
from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError


SETTINGS = {"key": "snmp", "enabled": True, "community": "test-only", "enabledV3": False}


@pytest.mark.parametrize("is_os", [False, True])
@pytest.mark.parametrize("settings", [
    SETTINGS,
    {"key": "snmp", "enabled": False, "enabledV3": False},
    {**SETTINGS, "enabledV3": True, "username": "example", "x_password": "synthetic-only"},
])
def test_set_site_snmp_settings(is_os, settings):
    payload = {**settings, "future": {"values": [False, None]}}
    before = deepcopy(payload)
    stored = [{**payload, "_id": "assigned", "extra": 7}]
    client = controller([response({"meta": {"rc": "ok"}, "data": stored})], os=is_os)
    token = base64.urlsafe_b64encode(json.dumps({"csrfToken": "example-csrf"}).encode()).decode().rstrip("=")
    client.session.cookies.set("TOKEN", f"header.{token}.signature", domain="controller.example")

    assert client.set_site_snmp_settings("office", payload) == stored
    assert payload == before
    (method, url, kwargs), = client.session.calls
    assert method == "POST"
    assert url == ORIGIN + ("/proxy/network" if is_os else "") + "/api/s/office/set/setting/snmp"
    assert kwargs["json"] == before
    assert kwargs["verify"] is True and kwargs["timeout"] == 8
    assert kwargs["allow_redirects"] is False
    if is_os:
        assert kwargs["headers"]["X-Csrf-Token"] == "example-csrf"


@pytest.mark.parametrize("payload", [
    None, [], {}, {**SETTINGS, "key": "mgmt"}, {**SETTINGS, "enabled": 1},
    {"key": "snmp", "enabled": False}, {**SETTINGS, "enabledV3": "false"},
    {"key": "snmp", "enabled": True, "enabledV3": False},
    {**SETTINGS, "community": ""}, {**SETTINGS, "community": "two words"},
    {**SETTINGS, "community": 123},
])
def test_reject_invalid_settings_before_io(payload):
    client = controller([])
    with pytest.raises(ValueError):
        client.set_site_snmp_settings("office", payload)
    assert client.session.calls == []


def test_reject_invalid_site_before_io():
    client = controller([])
    with pytest.raises(ValueError):
        client.set_site_snmp_settings("../office", SETTINGS)
    assert client.session.calls == []


@pytest.mark.parametrize("reply, error", [
    ({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}, UnifiAPIError),
    ({"meta": {"rc": "ok"}, "data": {}}, UnifiDataError),
])
def test_reject_failed_or_unreadable_response(reply, error):
    client = controller([response(reply)])
    with pytest.raises(error):
        client.set_site_snmp_settings("office", SETTINGS)
    assert len(client.session.calls) == 1
