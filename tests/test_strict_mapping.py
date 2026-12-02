"""strict_mapping=True: typed reads raise instead of silently returning fewer rows."""

import json
import logging
import secrets
from unittest import mock

import pytest
import requests

from unifi_controller_api import UnifiController
from unifi_controller_api.exceptions import UnifiDataError

CANARY = "canary-" + secrets.token_hex(8)

# Typed reads, each given a record that lacks fields its model requires.
UNMAPPABLE = [
    ("get_unifi_site", {"include_health": False}, "UnifiSite"),
    ("get_unifi_site_device", {"site_name": "default"}, "UnifiDevice"),
    ("get_unifi_site_client", {"site_name": "default"}, "UnifiClient"),
    ("get_unifi_site_event", {"site_name": "default"}, "UnifiEvent"),
    ("get_unifi_site_alarm", {"site_name": "default"}, "UnifiAlarm"),
    ("get_unifi_site_wlanconf", {"site_name": "default"}, "UnifiWlanConf"),
    ("get_unifi_site_rogueap", {"site_name": "default"}, "UnifiRogueAp"),
    ("get_unifi_site_networkconf", {"site_name": "default"}, "UnifiNetworkConf"),
]
RECORD = {"desc": CANARY, "x_passphrase": CANARY, "unexpected": CANARY}


def make_controller(records, **options):
    def respond(*args, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"meta": {"rc": "ok"}, "data": records}).encode()
        return response

    with mock.patch.object(UnifiController, "authenticate"):
        controller = UnifiController("https://controller.example", "user", "password", **options)
    controller.session = mock.Mock(get=respond, request=respond, cookies=requests.cookies.RequestsCookieJar())
    return controller


@pytest.mark.parametrize("method, kwargs, model", UNMAPPABLE)
def test_default_still_skips_unmappable_records(method, kwargs, model):
    assert getattr(make_controller([dict(RECORD)]), method)(raw=False, **kwargs) == []


@pytest.mark.parametrize("method, kwargs, model", UNMAPPABLE)
def test_strict_mapping_raises_with_model_and_missing_fields_only(method, kwargs, model, caplog):
    controller = make_controller([dict(RECORD)], strict_mapping=True)

    with caplog.at_level(logging.DEBUG, logger="unifi_controller_api"):
        with pytest.raises(UnifiDataError) as caught:
            getattr(controller, method)(raw=False, **kwargs)

    message = str(caught.value)
    assert model in message and "missing required fields" in message
    assert CANARY not in message  # names fields, never values
    assert CANARY not in caplog.text
    assert isinstance(caught.value.__cause__, TypeError)


def test_strict_mapping_raises_for_health_entries_without_a_subsystem():
    controller = make_controller([{"status": "ok"}], strict_mapping=True)
    with pytest.raises(UnifiDataError, match="subsystem"):
        controller.get_unifi_site_health("default", raw=False)


def test_strict_mapping_does_not_change_raw_reads():
    records = [dict(RECORD)]
    assert make_controller(records, strict_mapping=True).get_unifi_site_wlanconf("default") == records


def test_strict_devices_report_stops_instead_of_skipping_a_site():
    controller = make_controller([dict(RECORD)], strict_mapping=True)
    with pytest.raises(UnifiDataError, match="UnifiDevice"):
        controller.devices_report([{"name": "default", "desc": "Default"}])

    assert make_controller([dict(RECORD)]).devices_report([{"name": "default", "desc": "Default"}]) == []
