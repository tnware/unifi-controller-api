"""Source-derived read contracts and Wi-Fi pagination observations."""
import copy
from typing import cast

import pytest

from test_modern_network_resources import Session as RecordingSession, controller, response
from test_network_diagnostics_v2 import QUERY


@pytest.mark.parametrize('mac', [None, True, 123, '', ' 00:00:5e:00:53:01', '00:00:5e:00:53:01 ',
                                '00005e005301', '00-00-5e-00-53-01', '00:00:5e:00:53:01/other',
                                '00%3A00%3A5e%3A00%3A53%3A01', '00:00:5g:00:53:01'])
def test_device_link_target_requires_a_literal_colon_separated_mac(mac):
    client = controller([])
    with pytest.raises(ValueError):
        client.get_device_wireless_links_v2('default', mac)
    assert cast(RecordingSession, client.session).calls == []


@pytest.mark.parametrize('is_os', [False, True])
def test_device_mac_case_is_preserved_and_only_url_encoding_is_applied(is_os):
    client = controller([response({'device_mac': '00:00:5E:00:53:AB', 'future': [None, False]})], os=is_os)
    before = '00:00:5E:00:53:AB'
    result = client.get_device_wireless_links_v2('selected-site', before)
    session = cast(RecordingSession, client.session)
    assert session.calls[0][1].endswith('/device/00%3A00%3A5E%3A00%3A53%3AAB/wireless-links')
    assert result == {'device_mac': before, 'future': [None, False]}
    assert before == '00:00:5E:00:53:AB'


def test_explicit_next_page_passes_the_cursor_and_does_not_invent_page_number():
    pages = [
        {'data': [{'id': 'event-a'}], 'total_element_count': 2, 'total_page_count': 2,
         'last_event_cursor': 900, 'future': False},
        {'data': [{'id': 'event-b'}], 'total_element_count': 2, 'total_page_count': 2,
         'last_event_cursor': 800, 'future': None},
    ]
    client = controller([response(p) for p in pages])
    query = copy.deepcopy(QUERY)
    first = client.get_wifi_connectivity_events_v2('default', query)
    assert first == pages[0] and 'page_number' not in first
    session = cast(RecordingSession, client.session)
    assert len(session.calls) == 1
    next_query = {**query, 'pageNumber': 1, 'lastEventCursor': first['last_event_cursor']}
    original = copy.deepcopy(next_query)
    second = client.get_wifi_connectivity_events_v2('default', next_query)
    assert second == pages[1] and 'page_number' not in second
    assert session.calls[1][2]['json'] == original and next_query == original
    assert 'lastEventCursor' not in query and len(session.calls) == 2


def test_query_filters_and_opaque_cursor_are_not_rewritten_or_cached():
    payload = {**copy.deepcopy(QUERY), 'clientMacs': ['00:00:5e:00:53:01'],
               'sourceRadioBands': ['future-band'], 'pageNumber': 1,
               'lastEventCursor': {'future': [False, None, 0]}}
    original = copy.deepcopy(payload)
    client = controller([response({'data': [], 'total_element_count': 0, 'total_page_count': 0})])
    assert client.get_wifi_connectivity_events_v2('default', payload) == {
        'data': [], 'total_element_count': 0, 'total_page_count': 0}
    assert cast(RecordingSession, client.session).calls[0][2]['json'] == original
    assert payload == original


def test_wireless_relationships_and_mdns_definitions_keep_unknown_fields():
    links = [{'device_mac': '00:00:5e:00:53:01', 'wireless_uplink_mac': None,
              'wireless_downlink_macs': [], 'future': {'counter': 0}}]
    definitions = [{'code': 1, 'name': 'Example service', 'future': [False, None]}]
    client = controller([response(links), response(definitions)])
    assert client.get_wireless_links_v2('default') == links
    assert client.get_mdns_services_v2('default') == definitions
