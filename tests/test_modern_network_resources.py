"""Synthetic contracts for the additive request API and modern read resources."""

import base64
import json
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from unifi_controller_api import UnifiController
from unifi_controller_api.exceptions import UnifiAPIError, UnifiAuthenticationError, UnifiDataError

ORIGIN = "https://controller.example"
RESOURCES = [
    ("get_content_filtering_policies_v2", "content-filtering"),
    ("get_traffic_rules_v2", "trafficrules"),
    ("get_traffic_routes_v2", "trafficroutes"),
    ("get_qos_rules_v2", "qos-rules"),
]


def response(data=None, status=200, url=ORIGIN + "/api/example"):
    result = requests.Response()
    result.status_code = status
    result.url = url
    result._content = json.dumps(data).encode()
    return result


class Session:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []
        self.cookies = requests.cookies.RequestsCookieJar()

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        result = next(self.replies)
        if isinstance(result, BaseException):
            raise result
        return result


def controller(replies, os=False):
    client = UnifiController.__new__(UnifiController)
    client.controller_url = ORIGIN + ("/proxy/network" if os else "")
    client.original_controller_url = ORIGIN
    client.is_udm_pro = os
    client.session = Session(replies)
    client.verify_ssl = True
    client.request_timeout = 8
    client.auth_retry_enabled = False
    client.auth_retry_count = 1
    client.auth_retry_delay = 0.1
    return client


@pytest.mark.parametrize("data", [[], {}, {"future": {"nested": [1, None, False]}},
    [{"_id": "example", "unknown": 3}], None, True, 0, "literal",
    {"meta": {"rc": "ok"}, "data": [{"unknown": "retained"}]}])
def test_json_preserves_values_shapes_envelopes_and_unknown_fields(data):
    client = controller([response(data)])
    assert client.request_json("GET", "/api/example") == data
    assert client.session.calls[0][2]["allow_redirects"] is False


def test_response_interface_retains_response_and_application_envelope():
    reply = response({"meta": {"rc": "error", "msg": "api.err.NoPermission"}})
    client = controller([reply])
    assert client.request("GET", "/api/example") is reply


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "get"])
def test_method_and_payload_reach_existing_transport_unchanged(method):
    client = controller([response({})])
    payload = [{"unknown": {"enabled": False}}, 2]
    headers = {"X-Example": "value"}
    client.request(method, "/api/example", json_payload=payload, headers=headers, timeout=2.5,
                   params={"name": "one two", "tag": ["a", "b"]})
    sent_method, url, kwargs = client.session.calls[0]
    assert sent_method == method.upper()
    assert parse_qs(urlsplit(url).query) == {"name": ["one two"], "tag": ["a", "b"]}
    assert kwargs["json"] == payload and kwargs["headers"] == headers
    assert headers == {"X-Example": "value"}
    assert kwargs["timeout"] == 2.5 and kwargs["verify"] is True
    assert kwargs["allow_redirects"] is False


def test_default_timeout_and_none_body_keep_existing_semantics():
    client = controller([response({})])
    client.request("GET", "/api/example")
    kwargs = client.session.calls[0][2]
    assert kwargs["timeout"] == 8 and "json" not in kwargs


@pytest.mark.parametrize("path", ["https://attacker.example/api", "//attacker.example/api", "api/no-slash",
    "/../api", "/api/../other", "/api/./other", "/api/%2e%2e/other", "/api/%252e%252e/other",
    "/api/%2f%2fattacker", "/api\\other", "/api/%5cother", "/api/x?token=secret", "/api/x#fragment",
    "/api/line\nbreak", "/api/%0abreak", "/api/space here", None])
def test_escaping_or_ambiguous_paths_fail_before_sending(path):
    client = controller([])
    with pytest.raises(ValueError):
        client.request("GET", path)
    assert client.session.calls == []


@pytest.mark.parametrize("method", ["TRACE", "CONNECT", "GET ", "", None])
def test_invalid_methods_are_rejected_not_repaired(method):
    client = controller([])
    with pytest.raises(ValueError):
        client.request(method, "/api/example")
    assert not client.session.calls


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_not_followed_or_treated_as_success(status):
    reply = response({}, status)
    reply.headers["Location"] = "https://elsewhere.example/collect"
    client = controller([reply])
    with pytest.raises(UnifiAPIError) as error:
        client.request_json("POST", "/api/example", json_payload={"private": "synthetic"})
    assert error.value.status_code == status and len(client.session.calls) == 1
    assert client.session.calls[0][2]["allow_redirects"] is False


@pytest.mark.parametrize("status", [400, 401, 403, 404, 405, 500])
def test_http_errors_preserve_details_without_fallback(status):
    body = {"meta": {"rc": "error", "msg": "api.err.Example"}, "future": {"detail": 1}}
    reply = response(body, status)
    client = controller([reply])
    with pytest.raises(UnifiAPIError) as error:
        client.request_json("GET", "/api/example")
    assert error.value.status_code == status and error.value.response_json == body
    assert len(client.session.calls) == 1


def test_application_error_preserves_structured_context():
    body = {"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": [], "unknown": True}
    client = controller([response(body)])
    with pytest.raises(UnifiAPIError) as error:
        client.request_json("PUT", "/api/example", json_payload={"enabled": False})
    assert error.value.status_code == 200
    assert error.value.method == "PUT" and error.value.response_json == body


@pytest.mark.parametrize("method,status", [("GET", 204), ("HEAD", 200)])
def test_no_content_cases_do_not_decode_json(method, status):
    reply = response({}, status)
    reply._content = b""
    client = controller([reply])
    assert client.request_json(method, "/api/example") is None


def test_non_json_is_an_error_not_empty_success():
    reply = response({})
    reply._content = b"<html>synthetic-private-body</html>"
    client = controller([reply])
    with pytest.raises(UnifiDataError) as error:
        client.request_json("GET", "/api/example")
    assert "synthetic-private-body" not in str(error.value)


@pytest.mark.parametrize("helper,resource", RESOURCES)
@pytest.mark.parametrize("rows", [[], [{"_id": "example", "enabled": False,
    "future": {"nested": [None, "retained"]}}]])
def test_resource_helpers_are_exact_reads_and_preserve_rows(helper, resource, rows):
    client = controller([response(rows)], os=True)
    assert getattr(client, helper)("selected-site") == rows
    method, url, kwargs = client.session.calls[0]
    assert method == "GET" and url == ORIGIN + "/proxy/network/v2/api/site/selected-site/" + resource
    assert "json" not in kwargs


@pytest.mark.parametrize("helper,resource", RESOURCES)
@pytest.mark.parametrize("data", [{"data": []}, None, ["not-a-record"]])
def test_resource_helpers_reject_unqualified_collection_shapes(helper, resource, data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        getattr(client, helper)("default")


@pytest.mark.parametrize("site", [" default ", "../other", "default/extra", "encoded%2fsite", "", None])
def test_helpers_do_not_normalize_malformed_site_identifiers(site):
    client = controller([])
    for helper, _ in RESOURCES:
        with pytest.raises(ValueError):
            getattr(client, helper)(site)
    assert not client.session.calls


def test_modern_speedtest_history_is_not_flattened_or_legacy_history():
    body = {"data": {"interface-example": [{"time": 1700000000000, "future": 1}]}, "unknown": True}
    client = controller([response(body)])
    assert client.get_speedtest_history_v2("default") == body
    assert client.session.calls[0][1].endswith("/v2/api/site/default/speedtest")
    assert client.session.calls[0][0] == "GET"


@pytest.mark.parametrize("data", [[], None, "not-an-object"])
def test_speedtest_history_rejects_wrong_top_level_shape(data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        client.get_speedtest_history_v2("default")


def test_timeout_transport_failure_is_not_retried_as_another_endpoint():
    client = controller([requests.Timeout("synthetic timeout")])
    with pytest.raises(UnifiAPIError):
        client.request_json("GET", "/api/example")
    assert len(client.session.calls) == 1


def jwt(csrf):
    body = base64.urlsafe_b64encode(json.dumps({"csrfToken": csrf}).encode()).decode().rstrip("=")
    return "header." + body + ".signature"


@pytest.mark.parametrize("is_os,prefix,login", [(True, "/proxy/network", "/api/auth/login"),
                                               (False, "", "/api/login")])
@pytest.mark.parametrize("redirect_on_retry", [False, True])
def test_real_session_authentication_and_csrf_refresh_share_the_existing_owner(monkeypatch, is_os, prefix, login, redirect_on_retry):
    session = requests.Session()
    seen = []
    logins = []

    def adapter_send(adapter, request, **kwargs):
        seen.append((request.method, request.url, dict(request.headers), kwargs))
        if request.url == ORIGIN + login:
            logins.append(request)
            session.cookies.set("TOKEN", jwt("fresh" if len(logins) > 1 else "original"), domain="controller.example")
            return response({"meta": {"rc": "ok"}}, url=request.url)
        assert request.url == ORIGIN + prefix + "/api/example"
        count = len([x for x in seen if x[0] == "PUT"])
        reply = response({"success": True}, 401 if count == 1 else 200, request.url)
        reply.request = request
        assert json.loads(request.body) == {"future": [False]}
        if count > 1 and redirect_on_retry:
            reply.status_code = 307
            reply.headers["Location"] = "https://elsewhere.example/collect"
        return reply

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", adapter_send)
    # __init__ authenticates; inject one real Session so the test covers both phases.
    monkeypatch.setattr("unifi_controller_api.api_client.requests.Session", lambda: session)
    client = UnifiController(ORIGIN, "synthetic-user", "synthetic-password", is_udm_pro=is_os,
                             request_timeout=9, auth_retry_count=1, auth_retry_delay=0.1)
    if redirect_on_retry:
        with pytest.raises(UnifiAPIError, match="redirect refused"):
            client.request_json("PUT", "/api/example", json_payload={"future": [False]}, timeout=3)
    else:
        assert client.request_json("PUT", "/api/example", json_payload={"future": [False]}, timeout=3) == {"success": True}
    assert [m for m, *_ in seen] == ["POST", "PUT", "POST", "PUT"]
    assert seen[0][3]["timeout"] == 9 and seen[2][3]["timeout"] == 9
    assert seen[1][3]["timeout"] == seen[3][3]["timeout"] == 3
    # requests.Session consumes allow_redirects before HTTPAdapter.send. The
    # redirect-on-retry case proves no fifth, cross-origin send can escape.
    assert len(seen) == 4
    if is_os:
        assert seen[1][2]["X-Csrf-Token"] == "original"
        assert seen[3][2]["X-Csrf-Token"] == "fresh"
    else:
        assert "X-Csrf-Token" not in seen[1][2]
    session.close()


def test_exhausted_authentication_is_not_an_empty_collection():
    client = controller([response({}, 401), response({}, 401)])
    client.auth_retry_enabled = True
    client._username, client._password = "synthetic", "synthetic"
    client.authenticate = lambda *args: None
    with pytest.raises(UnifiAuthenticationError):
        client.get_content_filtering_policies_v2("default")
    assert len(client.session.calls) == 2


def test_legacy_invoker_keeps_response_and_redirect_argument_contract():
    reply = response({"data": []})
    client = controller([reply])
    assert client._invoke_api_call("GET", ORIGIN + "/api/example") is reply
    assert "allow_redirects" not in client.session.calls[0][2]
