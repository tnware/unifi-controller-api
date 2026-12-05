"""DHCP API contracts, using synthetic records only."""
import copy

import pytest

from test_modern_network_resources import controller, response
from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError


READS = [
    ('get_dhcp_leases_v2', (), '/v2/api/site/selected-site/active-leases'),
    ('get_dhcp_leases_v2', ('network-id',), '/v2/api/site/selected-site/active-leases/network-id'),
    ('get_dhcp_excluded_ips_v2', ('network-id',), '/v2/api/site/selected-site/excluded-ips/network-id'),
]


@pytest.mark.parametrize('name,args,path', READS)
@pytest.mark.parametrize('is_os', [False, True])
def test_native_reads_preserve_the_whole_object(name, args, path, is_os):
    value = {'dhcp_lease_info': [{'ip': '192.0.2.123', 'lease_expiration_time': 1700000000,
                                 'future': {'false': False, 'null': None}}],
             'future': {'nested': [0, None, False]}}
    client = controller([response(value)], os=is_os)
    assert getattr(client, name)('selected-site', *args) == value
    method, url, kwargs = client.session.calls[0]
    assert method == 'GET'
    assert url == 'https://controller.example'+('/proxy/network' if is_os else '')+path
    assert kwargs['verify'] is True and kwargs['timeout'] == 8
    assert kwargs['allow_redirects'] is False


@pytest.mark.parametrize('name,args,path', READS)
@pytest.mark.parametrize('value', [[], None, 'leases', 1])
def test_object_reads_reject_wrong_top_level_shape(name, args, path, value):
    client = controller([response(value)])
    with pytest.raises(UnifiDataError):
        getattr(client, name)('selected-site', *args)


@pytest.mark.parametrize('name,args,path', READS)
@pytest.mark.parametrize('site', ['', None, '../site', 'site/name', 'encoded%2fsite'])
def test_read_site_validation_precedes_io(name, args, path, site):
    client = controller([])
    with pytest.raises(ValueError):
        getattr(client, name)(site, *args)
    assert client.session.calls == []


@pytest.mark.parametrize('name', ['get_dhcp_leases_v2', 'get_dhcp_excluded_ips_v2'])
@pytest.mark.parametrize('network', ['', '../network', 'space id', 'encoded%2fid', 'id?query'])
def test_network_ids_are_not_repaired_or_sent(name, network):
    client = controller([])
    with pytest.raises(ValueError):
        getattr(client, name)('selected-site', network)
    assert client.session.calls == []


def test_custom_option_read_preserves_legacy_data_records():
    records = [{'_id': 'option-id', 'name': 'Example', 'code': 224, 'type': 'text',
                'future': {'nested': [False, None]}}]
    client = controller([response({'meta': {'rc': 'ok'}, 'data': records})])
    assert client.get_dhcp_options('selected-site') == records
    assert client.session.calls[0][0:2] == ('GET', 'https://controller.example/api/s/selected-site/rest/dhcpoption')


@pytest.mark.parametrize('name,args,path', READS)
def test_native_read_application_errors_are_not_empty_success(name, args, path):
    client = controller([response({'meta': {'rc': 'error', 'msg': 'synthetic failure'}})])
    with pytest.raises(UnifiAPIError):
        getattr(client, name)('selected-site', *args)


def test_range_update_sends_exact_configuration_without_reallocating_or_extra_reads():
    payload = {'_id': 'network-id', 'dhcpd_start': '192.0.2.105', 'dhcpd_stop': '192.0.2.240',
               'dhcpd_leasetime': 86400, 'dhcpd_user_option_option-id': 'example',
               'dhcpdv6_start': '::2', 'dhcpdv6_stop': '::7d1',
               'future': {'retained': [False, None, 0]}}
    original = copy.deepcopy(payload)
    stored = dict(payload, future_controller_field=True)
    client = controller([response({'meta': {'rc': 'ok'}, 'data': [stored]})])
    assert client.update_network_configuration('selected-site', 'network-id', payload) == [stored]
    assert payload == original
    assert len(client.session.calls) == 1
    assert client.session.calls[0][2]['json'] == original


@pytest.mark.parametrize('is_os', [False, True])
def test_create_reservation_is_one_client_configuration_write(is_os):
    record = {'_id': 'client-id', 'mac': '00:00:5e:00:53:01', 'network_id': 'network-id',
              'fixed_ip': '192.0.2.50', 'use_fixedip': True, 'future': [None, False]}
    client = controller([response({'meta': {'rc': 'ok'}, 'data': [record]})], os=is_os)
    assert client.create_dhcp_reservation('selected-site', '00-00-5E-00-53-01', 'network-id',
                                          '192.0.2.50', name='Example') == [record]
    assert len(client.session.calls) == 1
    method, url, kwargs = client.session.calls[0]
    assert method == 'POST'
    assert url == 'https://controller.example'+('/proxy/network' if is_os else '')+'/api/s/selected-site/rest/user'
    assert kwargs['json'] == {'mac': '00:00:5e:00:53:01', 'network_id': 'network-id',
                              'fixed_ip': '192.0.2.50', 'use_fixedip': True, 'name': 'Example'}
    assert kwargs['timeout'] == 8 and kwargs['verify'] is True


@pytest.mark.parametrize('address', ['not-an-ip', '192.0.2.256', '2001:db8::1', '192.0.2.1/24', '', None, 123])
def test_reservation_bad_address_fails_before_io(address):
    client = controller([])
    with pytest.raises(ValueError):
        client.create_dhcp_reservation('selected-site', '00:00:5e:00:53:01', 'network-id', address)
    assert client.session.calls == []


@pytest.mark.parametrize('mac', ['', None, 123, '00:11:22', '00:11:22:33:44:zz'])
def test_reservation_bad_mac_fails_before_io(mac):
    client = controller([])
    with pytest.raises(ValueError):
        client.create_dhcp_reservation('selected-site', mac, 'network-id', '192.0.2.50')
    assert client.session.calls == []


@pytest.mark.parametrize('network_id,expected', [(None, ['a', 'b']), ('network-id', ['a']), ('other', ['b'])])
def test_reservation_list_filters_offline_config_without_dropping_unknown_fields(network_id, expected):
    rows = [dict(_id='a', use_fixedip=True, network_id='network-id', fixed_ip='192.0.2.50', future=[None]),
            dict(_id='b', use_fixedip=True, network_id='other', fixed_ip='198.51.100.2'),
            dict(_id='c', use_fixedip=False, network_id='network-id', fixed_ip='192.0.2.51'),
            dict(_id='d', name='Dynamic')]
    client = controller([response({'data': rows, 'meta': {'rc': 'ok'}})])
    returned = client.get_dhcp_reservations('selected-site', network_id)
    assert returned == [row for row in rows if row['_id'] in expected]
    assert len(client.session.calls) == 1


def test_clearing_a_reservation_only_toggles_the_config_and_retains_client():
    retained = {'_id': 'client-id', 'use_fixedip': False, 'future': 'retained'}
    client = controller([response({'meta': {'rc': 'ok'}, 'data': [retained]})])
    assert client.set_client_fixed_ip('selected-site', 'client-id', False) == [retained]
    assert len(client.session.calls) == 1
    method, url, kwargs = client.session.calls[0]
    assert method == 'PUT' and url.endswith('/rest/user/client-id')
    assert kwargs['json'] == {'use_fixedip': False}


@pytest.mark.parametrize('name', ['get_dhcp_options', 'get_dhcp_reservations'])
@pytest.mark.parametrize('data', [{}, 'records', None, [False], ['record']])
def test_legacy_dhcp_readers_reject_non_object_record_lists(name, data):
    client = controller([response({'meta': {'rc': 'ok'}, 'data': data})])
    with pytest.raises(UnifiDataError):
        getattr(client, name)('selected-site')


@pytest.mark.parametrize('name', ['get_dhcp_options', 'get_dhcp_reservations'])
@pytest.mark.parametrize('site', ['', None, '../other', 'site/name'])
def test_legacy_dhcp_readers_validate_site_before_io(name, site):
    client = controller([])
    with pytest.raises(ValueError):
        getattr(client, name)(site)
    assert client.session.calls == []


@pytest.mark.parametrize('network', ['', '../other', 'id?query'])
def test_create_and_list_reservations_validate_target_before_io(network):
    client = controller([])
    with pytest.raises(ValueError):
        client.create_dhcp_reservation('selected-site', '00:00:5e:00:53:01', network, '192.0.2.50')
    with pytest.raises(ValueError):
        client.get_dhcp_reservations('selected-site', network)
    assert client.session.calls == []
