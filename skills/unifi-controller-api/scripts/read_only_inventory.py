#!/usr/bin/env python3
"""Isolated, guarded CLI example. Never use its patching in a concurrent service."""

import argparse
import getpass
from importlib.metadata import version
import inspect
import json
import logging
import math
from pathlib import Path
import re
import sys
from unittest.mock import patch
from typing import Any, Dict, List, cast
from urllib.parse import urlsplit

import requests
from unifi_controller_api import UnifiController
from unifi_controller_api.exceptions import (
    UnifiAPIError,
    UnifiAuthenticationError,
    UnifiDataError,
)
from unifi_controller_api.models.device import UnifiDevice


class InputError(Exception):
    """Invalid or missing nonsecret configuration/credential handoff."""


class SafetyError(Exception):
    """A request crossed the example's exact allowlist."""


class VerificationError(Exception):
    """Unexpected or inconsistent controller data."""


class ScopeError(Exception):
    """The operator must select an accessible internal site name."""


def installation_info():
    return {
        "package": "unifi-controller-api",
        "version": version("unifi-controller-api"),
        "native_request_timeout": "request_timeout" in inspect.signature(
            UnifiController.__init__).parameters,
    }


def controller_origin(value) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise InputError()
    # Force port validation before any authentication or secret-store handoff.
    _ = parsed.port
    canonical = requests.Request("GET", value).prepare().url
    if canonical is None:
        raise InputError()
    return canonical.rstrip("/")


def valid_site(value) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        raise ScopeError()
    return value


class InventorySession(requests.Session):
    """Allow exactly one login and the selected discovery GETs, with no redirects."""

    def __init__(self, origin, mode, timeout, verify):
        super().__init__()
        self.timeout = timeout
        self.tls_verify = verify
        self.trust_env = False  # Do not send local credentials via ambient proxies/netrc.
        self.base = origin + ("/proxy/network" if mode == "unifi-os" else "")
        self.login = origin + ("/api/auth/login" if mode == "unifi-os" else "/api/login")
        self.allowed_gets = {self.base + "/api/self/sites"}
        self.login_count = 0
        self.get_count = 0

    def select_site(self, site):
        self.allowed_gets.add(self.base + "/api/s/" + valid_site(site) + "/stat/device-basic")

    def send(self, request, **kwargs):
        if request.method == "POST" and request.url == self.login and self.login_count == 0:
            self.login_count += 1
        elif request.method == "GET" and request.url in self.allowed_gets and self.get_count < 3:
            self.get_count += 1
        else:
            raise SafetyError()
        kwargs.update(timeout=self.timeout, verify=self.tls_verify, allow_redirects=False)
        response = super().send(request, **kwargs)
        if 300 <= response.status_code < 400:
            raise SafetyError()
        # Do not let older SDKs mistake HTTP-200 meta errors for successful records.
        if 200 <= response.status_code < 300:
            try:
                data = response.json()
            except ValueError:
                raise VerificationError() from None
            if isinstance(data, dict) and isinstance(data.get("meta"), dict):
                if data["meta"].get("rc") == "error":
                    raise VerificationError()
        return response


def run_inventory(origin, mode, site, username, password, timeout=10.0, verify=True):
    origin = controller_origin(origin)
    if mode not in ("unifi-os", "legacy") or not math.isfinite(timeout) or not 0 < timeout <= 120:
        raise InputError()
    if site is not None:
        valid_site(site)
    if verify is not True and (not isinstance(verify, str) or not Path(verify).is_file()):
        raise InputError()
    session = InventorySession(origin, mode, timeout, verify)
    info = installation_info()
    kwargs: Dict[str, Any] = dict(controller_url=origin, username=username, password=password,
                  is_udm_pro=mode == "unifi-os", verify_ssl=verify,
                  auto_model_mapping=False, auth_retry_enabled=False)
    if info["native_request_timeout"]:
        kwargs["request_timeout"] = timeout
    previous_logging = logging.root.manager.disable
    # Older SDK diagnostics and exception strings can reflect sensitive data.
    # This is a single-purpose CLI, not a logging configuration for a host service.
    logging.disable(logging.CRITICAL)
    try:
        # The SDK authenticates in __init__ and has no public session injection.
        # Limit this constructor patch to this isolated, single-threaded example.
        with patch("unifi_controller_api.api_client.requests.Session", return_value=session):
            client = UnifiController(**kwargs)
        sites = cast(List[Dict[str, Any]], client.get_unifi_site(include_health=False, raw=True))
        if not isinstance(sites, list) or not all(isinstance(row, dict) for row in sites):
            raise VerificationError()
        if site is None:
            if len(sites) != 1:
                raise ScopeError()
            site = valid_site(sites[0].get("name"))
        if site not in {row.get("name") for row in sites}:
            raise ScopeError()
        selected_site = valid_site(site)
        session.select_site(selected_site)
        raw = cast(List[Dict[str, Any]], client.get_unifi_site_device(
            site_name=selected_site, detailed=False, raw=True))
        typed = cast(List[UnifiDevice], client.get_unifi_site_device(
            site_name=selected_site, detailed=False, raw=False))
        if (not isinstance(raw, list) or not isinstance(typed, list)
                or not all(isinstance(row, dict) and row.get("mac") for row in raw)
                or len(raw) != len(typed)
                or {row["mac"] for row in raw} != {row.mac for row in typed}):
            raise VerificationError()
        return dict(info, ok=True, site_selected=True, site_count=len(sites),
                    device_count=len(raw), typed_identity_match=True,
                    login_requests=session.login_count, get_requests=session.get_count,
                    configuration_writes=0)
    finally:
        session.close()
        logging.disable(previous_logging)


def credentials(stream, from_stdin):
    if from_stdin:
        text = stream.read(65_537)
        if len(text) > 65_536:
            raise InputError()
        try:
            values = json.loads(text)
        except ValueError:
            raise InputError() from None
        if not isinstance(values, dict):
            raise InputError()
        username, password = values.get("username"), values.get("password")
    else:
        if not stream.isatty():
            raise InputError()
        username = input("Local controller username: ")
        password = getpass.getpass("Local controller password: ")
    if not all(isinstance(value, str) and value for value in (username, password)):
        raise InputError()
    return username, password


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-install", action="store_true", help="Inspect package without network or secrets")
    parser.add_argument("--url", help="HTTPS controller origin, without /proxy/network")
    parser.add_argument("--mode", choices=("unifi-os", "legacy"))
    parser.add_argument("--site", help="Exact internal site name; required if discovery is ambiguous")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request seconds, maximum 120")
    parser.add_argument("--ca-bundle", help="Trusted CA bundle for the selected controller")
    parser.add_argument("--credentials-stdin", action="store_true", help="Read approved secret-provider JSON from stdin")
    args = parser.parse_args(argv)
    try:
        if args.check_install:
            print(json.dumps(installation_info()))
            return 0
        if (not args.url or not args.mode or not math.isfinite(args.timeout)
                or not 0 < args.timeout <= 120):
            raise InputError()
        origin = controller_origin(args.url)
        if args.site is not None:
            valid_site(args.site)
        if args.ca_bundle and not Path(args.ca_bundle).is_file():
            raise InputError()
        username, password = credentials(sys.stdin, args.credentials_stdin)
        result = run_inventory(origin, args.mode, args.site, username, password,
                               args.timeout, args.ca_bundle or True)
        print(json.dumps(result))
        return 0
    except ScopeError:
        category = "select_accessible_internal_site"
    except InputError:
        category = "check_configuration_or_approved_credential_handoff"
    except SafetyError:
        category = "request_or_redirect_blocked"
    except requests.exceptions.SSLError:
        category = "tls_verification_failed"
    except requests.exceptions.Timeout:
        category = "request_timed_out"
    except UnifiAuthenticationError:
        category = "authentication_failed"
    except UnifiAPIError:
        category = "api_request_failed"
    except UnifiDataError:
        category = "invalid_controller_response"
    except requests.exceptions.RequestException:
        category = "connection_failed"
    except Exception:
        category = "verification_failed"
    # Do not stringify exceptions, controller responses or reflected credential input.
    print(json.dumps({"ok": False, "error": category}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
