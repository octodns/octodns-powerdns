#
#
#

from json import dumps, loads
from logging import getLogger
from os.path import dirname, join
from unittest import TestCase, skipIf
from unittest.mock import patch

from requests import HTTPError
from requests_mock import ANY
from requests_mock import mock as requests_mock

from octodns.provider import ProviderException, SupportsException
from octodns.provider.base import BaseProvider
from octodns.provider.plan import Plan
from octodns.provider.yaml import YamlProvider
from octodns.record import Record, ValidationError
from octodns.zone import Zone

from octodns_powerdns import (
    PowerDnsBaseProvider,
    PowerDnsProvider,
    _encode_zone_name,
    _escape_unescaped_semicolons,
)
from octodns_powerdns.record import PowerDnsLuaRecord, _PowerDnsLuaValue

try:
    from octodns_powerdns.record import _PowerDnsLuaValueValidator

    _powerdns_lua_validator = _PowerDnsLuaValueValidator('powerdns-lua-value')

    def _validate_lua(data):
        return _powerdns_lua_validator.validate(
            _PowerDnsLuaValue, data, PowerDnsLuaRecord._type
        )

except ImportError:

    def _validate_lua(data):
        return _PowerDnsLuaValue.validate(data, PowerDnsLuaRecord._type)


EMPTY_TEXT = '''
{
    "account": "",
    "dnssec": false,
    "id": "xunit.tests.",
    "kind": "Master",
    "last_check": 0,
    "masters": [],
    "mode_of_operation": "master",
    "name": "xunit.tests.",
    "notified_serial": 0,
    "rrsets": [],
    "serial": 2017012801,
    "soa_edit": "",
    "soa_edit_api": "default",
    "url": "api/v1/servers/localhost/zones/xunit.tests."
}
'''

with open('./tests/fixtures/powerdns-full-data.json') as fh:
    FULL_TEXT = fh.read()


class TestPowerDnsProvider(TestCase):
    def test_provider_version_detection(self):
        # Bad auth
        with requests_mock() as mock:
            mock.get(ANY, status_code=401, text='Unauthorized')

            with self.assertRaises(Exception) as ctx:
                provider = PowerDnsProvider('test', 'non.existent', 'api-key')
                provider.powerdns_version
            self.assertTrue('unauthorized' in str(ctx.exception))

        # Api not found
        with requests_mock() as mock:
            mock.get(ANY, status_code=404, text='Not Found')

            with self.assertRaises(Exception) as ctx:
                provider = PowerDnsProvider('test', 'non.existent', 'api-key')
                provider.powerdns_version
            self.assertTrue('404' in str(ctx.exception))

        # Test version detection
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.1.10"},
            )
            provider = PowerDnsProvider('test', 'non.existent', 'api-key')
            self.assertEqual(provider.powerdns_version, [4, 1, 10])

        # Test version detection for second time (should stay at 4.1.10)
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.2.0"},
            )
            self.assertEqual(provider.powerdns_version, [4, 1, 10])

        # Test version detection
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.2.0"},
            )

            # Reset version, so detection will try again
            provider._powerdns_version = None
            self.assertNotEqual(provider.powerdns_version, [4, 1, 10])

        # Test version detection with pre-releases
        with requests_mock() as mock:
            # Reset version, so detection will try again
            provider._powerdns_version = None
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.4.0-alpha1"},
            )
            self.assertEqual(provider.powerdns_version, [4, 4, 0])

            provider._powerdns_version = None
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.5.0-alpha0.435.master.gcb114252b"},
            )
            self.assertEqual(provider.powerdns_version, [4, 5, 0])

    def test_provider_version_config(self):
        # Test version 4.1.0
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.1.10"},
            )
            provider = PowerDnsProvider('test', 'non.existent', 'api-key')
            self.assertEqual(provider.soa_edit_api, 'default')
            self.assertEqual(provider.mode_of_operation, 'master')
            self.assertFalse(
                provider.check_status_not_found,
                'check_status_not_found should be false '
                'for version 4.1.x and below',
            )

        # Test version 4.2.0
        provider._powerdns_version = None
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.2.0"},
            )
            self.assertEqual(provider.soa_edit_api, 'default')
            self.assertEqual(provider.mode_of_operation, 'master')
            self.assertTrue(
                provider.check_status_not_found,
                'check_status_not_found should be true for version 4.2.x',
            )

        # Test version 4.3.0
        provider._powerdns_version = None
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.3.0"},
            )
            provider = PowerDnsProvider(
                'test',
                'non.existent',
                'api-key',
                soa_edit_api="soa-edit",
                mode_of_operation="slave",
            )
            self.assertEqual(provider.soa_edit_api, 'soa-edit')
            self.assertEqual(provider.mode_of_operation, 'slave')
            self.assertTrue(
                provider.check_status_not_found,
                'check_status_not_found should be true for version 4.3.x',
            )

        # Test version 4.5.0
        # mode_of_operation primary preffered over master and secondary prefered over slave.
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.5.0"},
            )
            provider = PowerDnsProvider(
                'test',
                'non.existent',
                'api-key',
                soa_edit_api="epoch",
                mode_of_operation="primary",
            )
            self.assertEqual(provider.soa_edit_api, 'epoch')
            self.assertEqual(provider.mode_of_operation, 'primary')
            self.assertTrue(
                provider.check_status_not_found,
                'check_status_not_found should be true for version 4.5.x',
            )

    def test_managed_attribute_validation(self):
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.2.0"},
            )

            with self.assertRaises(ValueError) as ctx:
                PowerDnsProvider(
                    'test',
                    'non.existent',
                    'api-key',
                    soa_edit_api='inception-increment',
                )
            self.assertTrue('invalid soa_edit_api', str(ctx.exception))

            # "Primary" is available since pdns v4.5
            with self.assertRaises(ValueError) as ctx:
                provider = PowerDnsProvider(
                    'test',
                    'non.existent',
                    'api-key',
                    mode_of_operation='primary',
                )
                provider.mode_of_operation()
            self.assertTrue('invalid mode_of_operation' in str(ctx.exception))

            # "foo" is never a valid option
            with self.assertRaises(ValueError) as ctx:
                provider = PowerDnsProvider(
                    'test', 'non.existent', 'api-key', mode_of_operation='foo'
                )
            self.assertTrue('invalid mode_of_operation' in str(ctx.exception))

    def test_server_id(self):
        # Default server_id is "localhost"
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        self.assertEqual(provider.server_id, 'localhost')

        # Custom server_id is used in the API URL
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/custom-id',
                status_code=200,
                json={'version': "4.5.0"},
            )
            provider = PowerDnsProvider(
                'test', 'non.existent', 'api-key', server_id='custom-id'
            )
            self.assertEqual(provider.server_id, 'custom-id')
            self.assertEqual(provider.powerdns_version, [4, 5, 0])

    def test_provider(self):
        # Test version detection
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8082/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.1.10"},
            )
            provider = PowerDnsProvider(
                'test',
                'non.existent',
                'api-key',
                strict_supports=False,
                # specifically testing a float here to make sure it doesn't
                # include the .1 when applied to the url
                port=8082.1,
            )
            self.assertEqual(provider.powerdns_version, [4, 1, 10])

        # Bad auth
        with requests_mock() as mock:
            mock.get(ANY, status_code=401, text='Unauthorized')

            with self.assertRaises(Exception) as ctx:
                zone = Zone('unit.tests.', [])
                provider.populate(zone)
            self.assertTrue('unauthorized' in str(ctx.exception))

        # General error
        with requests_mock() as mock:
            mock.get(ANY, status_code=502, text='Things caught fire')

            with self.assertRaises(HTTPError) as ctx:
                zone = Zone('unit.tests.', [])
                provider.populate(zone)
            self.assertEqual(502, ctx.exception.response.status_code)

        # Non-existent zone in PowerDNS <4.3.0 doesn't populate anything
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=422,
                json={'error': "Could not find domain 'unit.tests.'"},
            )
            zone = Zone('unit.tests.', [])
            provider.populate(zone)
            self.assertEqual(set(), zone.records)

        # Non-existent zone in PowerDNS >=4.2.0 doesn't populate anything

        provider._powerdns_version = [4, 2, 0]
        with requests_mock() as mock:
            mock.get(ANY, status_code=404, text='Not Found')
            zone = Zone('unit.tests.', [])
            provider.populate(zone)
            self.assertEqual(set(), zone.records)

        provider._powerdns_version = [4, 1, 0]

        # The rest of this is messy/complicated b/c it's dealing with mocking

        expected = Zone('unit.tests.', [])
        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config'),
            supports_root_ns=False,
            escaped_semicolons=False,
        )
        source.populate(expected)
        expected_n = len(expected.records) - 4
        self.assertEqual(26, expected_n)

        # No diffs == no changes
        with requests_mock() as mock:
            mock.get(ANY, status_code=200, text=FULL_TEXT)

            zone = Zone('unit.tests.', [])
            provider.populate(zone)
            self.assertEqual(26, len(zone.records))
            changes = expected.changes(zone, provider)
            self.assertEqual(0, len(changes))

        # Used in a minute
        def assert_rrsets_callback(request, context):
            data = loads(request.body)
            self.assertEqual(expected_n, len(data['rrsets']))
            return ''

        # No existing records -> creates for every record in expected
        with requests_mock() as mock:
            mock.get(ANY, status_code=200, text=EMPTY_TEXT)
            # post 201, is response to the create with data
            mock.patch(ANY, status_code=201, text=assert_rrsets_callback)

            plan = provider.plan(expected)
            self.assertEqual(expected_n, len(plan.changes))
            self.assertEqual(expected_n, provider.apply(plan))
            self.assertTrue(plan.exists)

        # Non-existent zone -> creates for every record in expected
        # OMG this is fucking ugly, probably better to ditch requests_mocks and
        # just mock things for real as it doesn't seem to provide a way to get
        # at the request params or verify that things were called from what I
        # can tell
        not_found = {'error': "Could not find domain 'unit.tests.'"}
        with requests_mock() as mock:
            # get 422's, unknown zone
            mock.get(ANY, status_code=422, text=dumps(not_found))
            # patch 422's, unknown zone
            mock.patch(ANY, status_code=422, text=dumps(not_found))
            # post 201, is response to the create with data
            mock.post(ANY, status_code=201, text=assert_rrsets_callback)

            plan = provider.plan(expected)
            self.assertEqual(expected_n, len(plan.changes))
            self.assertEqual(expected_n, provider.apply(plan))
            self.assertFalse(plan.exists)

        provider._powerdns_version = [4, 2, 0]
        with requests_mock() as mock:
            # get 404's, unknown zone
            mock.get(ANY, status_code=404, text='')
            # patch 404's, unknown zone
            mock.patch(ANY, status_code=404, text=dumps(not_found))
            # post 201, is response to the create with data
            mock.post(ANY, status_code=201, text=assert_rrsets_callback)

            plan = provider.plan(expected)
            self.assertEqual(expected_n, len(plan.changes))
            self.assertEqual(expected_n, provider.apply(plan))
            self.assertFalse(plan.exists)

        provider._powerdns_version = [4, 1, 0]
        with requests_mock() as mock:
            # get 422's, unknown zone
            mock.get(ANY, status_code=422, text=dumps(not_found))
            # patch 422's,
            data = {'error': "Key 'name' not present or not a String"}
            mock.patch(ANY, status_code=422, text=dumps(data))

            with self.assertRaises(HTTPError) as ctx:
                plan = provider.plan(expected)
                provider.apply(plan)
            response = ctx.exception.response
            self.assertEqual(422, response.status_code)
            self.assertTrue('error' in response.json())

        with requests_mock() as mock:
            # get 422's, unknown zone
            mock.get(ANY, status_code=422, text=dumps(not_found))
            # patch 500's, things just blew up
            mock.patch(ANY, status_code=500, text='')

            with self.assertRaises(HTTPError):
                plan = provider.plan(expected)
                provider.apply(plan)

        with requests_mock() as mock:
            # get 422's, unknown zone
            mock.get(ANY, status_code=422, text=dumps(not_found))
            # patch 500's, things just blew up
            mock.patch(ANY, status_code=422, text=dumps(not_found))
            # post 422's, something wrong with create
            mock.post(ANY, status_code=422, text='Hello Word!')

            with self.assertRaises(HTTPError):
                plan = provider.plan(expected)
                provider.apply(plan)

    def test_small_change(self):
        expected = Zone('unit.tests.', [])
        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config'),
            supports_root_ns=False,
            escaped_semicolons=False,
        )
        source.populate(expected)
        self.assertEqual(30, len(expected.records))

        # A small change to a single record
        with requests_mock() as mock:
            mock.get(ANY, status_code=200, text=FULL_TEXT)
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': '4.1.0'},
            )
            provider = PowerDnsProvider(
                'test', 'non.existent', 'api-key', strict_supports=False
            )

            missing = Zone(expected.name, [])
            # Find and delete the SPF record
            for record in expected.records:
                if record._type != 'SVCB':
                    missing.add_record(record)

            def assert_delete_callback(request, context):
                self.assertEqual(
                    {
                        'rrsets': [
                            {
                                'records': [
                                    {
                                        'content': '1 www.unit.tests.',
                                        'disabled': False,
                                    },
                                    {
                                        'content': '2 backups.unit.tests.',
                                        'disabled': False,
                                    },
                                ],
                                'changetype': 'DELETE',
                                'type': 'SVCB',
                                'name': 'svcb.unit.tests.',
                                'ttl': 3600,
                            }
                        ]
                    },
                    loads(request.body),
                )
                return ''

            mock.patch(ANY, status_code=201, text=assert_delete_callback)

            plan = provider.plan(missing)
            self.assertEqual(1, len(plan.changes))
            self.assertEqual(1, provider.apply(plan))

    def test_notify(self):
        expected = Zone('unit.tests.', [])
        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config'),
            supports_root_ns=False,
            escaped_semicolons=False,
        )
        source.populate(expected)

        # PUT /servers/{server_id}/zones/{zone_id}/notify should be invoked in apply()
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost/zones/unit.tests.',
                status_code=200,
                text=FULL_TEXT,
            )
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': '4.1.0'},
            )
            provider = PowerDnsProvider(
                'test',
                'non.existent',
                'api-key',
                strict_supports=False,
                notify=True,
                enable_dynamic=False,
            )

            missing = Zone(expected.name, [])
            # Find and delete the SPF record
            for record in expected.records:
                if record._type != 'SVCB':
                    missing.add_record(record)

            plan = provider.plan(missing)
            self.assertEqual(1, len(plan.changes))

            def mock_notify(request, context):
                mock.put(
                    'http://non.existent:8081/api/v1/servers/localhost/zones/unit.tests./notify',
                    status_code=200,
                    text='',
                )
                return ''

            mock.patch(
                'http://non.existent:8081/api/v1/servers/localhost/zones/unit.tests.',
                status_code=204,
                text=mock_notify,  # PUT /notify is invoked after PATCHing the zone
            )

            self.assertEqual(1, provider.apply(plan))

    def test_nameservers_params(self):
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost',
                status_code=200,
                json={'version': "4.1.10"},
            )
            with self.assertRaises(ProviderException) as ctx:
                PowerDnsProvider(
                    'test',
                    'non.existent',
                    'api-key',
                    nameserver_values=['8.8.8.8.', '9.9.9.9.'],
                    nameserver_ttl=600,
                )
            self.assertTrue(
                str(ctx.exception).startswith(
                    'nameserver_values parameter no longer supported'
                )
            )

        class ChildProvider(PowerDnsBaseProvider):
            log = getLogger('ChildProvider')

            def _get_nameserver_record(self, *args, **kwargs):
                pass

        with self.assertRaises(ProviderException) as ctx:
            with requests_mock() as mock:
                mock.get(
                    'http://non.existent:8081/api/v1/servers/localhost',
                    status_code=200,
                    json={'version': "4.1.10"},
                )
                ChildProvider('text', 'non.existent', 'api-key')
            self.assertTrue(
                str(ctx.exception).startswith(
                    '_get_nameserver_record no longer supported;'
                )
            )

    def test_unescaped_semicolon(self):
        # no escapes
        self.assertEqual('', _escape_unescaped_semicolons(''))
        self.assertEqual('hello', _escape_unescaped_semicolons('hello'))
        self.assertEqual(
            'hello world!', _escape_unescaped_semicolons('hello world!')
        )

        # good
        self.assertEqual('\\;', _escape_unescaped_semicolons('\\;'))
        self.assertEqual('foo\\;', _escape_unescaped_semicolons('foo\\;'))
        self.assertEqual(
            'foo\\; bar\\;', _escape_unescaped_semicolons('foo\\; bar\\;')
        )
        self.assertEqual(
            'foo\\; bar\\; baz\\;',
            _escape_unescaped_semicolons('foo\\; bar\\; baz\\;'),
        )

        # missing
        self.assertEqual('\\;', _escape_unescaped_semicolons(';'))
        self.assertEqual('foo\\;', _escape_unescaped_semicolons('foo;'))
        self.assertEqual(
            'foo\\; bar\\;', _escape_unescaped_semicolons('foo; bar;')
        )
        self.assertEqual(
            'foo\\; bar\\; baz\\;',
            _escape_unescaped_semicolons('foo; bar; baz;'),
        )

        # partial
        self.assertEqual(
            'foo\\; bar\\; baz\\;',
            _escape_unescaped_semicolons('foo; bar\\; baz;'),
        )

        # double escaped, left alone
        self.assertEqual('foo\\\\;', _escape_unescaped_semicolons('foo\\\\;'))

        # double ;;
        self.assertEqual('foo\\;\\;', _escape_unescaped_semicolons('foo\\;\\;'))
        self.assertEqual('foo\\;\\;', _escape_unescaped_semicolons('foo;\\;'))
        self.assertEqual('foo\\;\\;', _escape_unescaped_semicolons('foo\\;;'))
        self.assertEqual('foo\\;\\;', _escape_unescaped_semicolons('foo;;'))

    def test_list_zones(self):
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=200,
                json=[
                    {'other': 'stuff', 'name': 'zeta.net.'},
                    {'some': 42, 'name': 'alpha.com.'},
                ],
            )
            provider = PowerDnsProvider(
                'test', 'non.existent', 'api-key', strict_supports=False
            )
            self.assertEqual(['alpha.com.', 'zeta.net.'], provider.list_zones())

    def test_data_for_DS_compat(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')

        rrset = {
            'records': [{'content': 'one two three four'}],
            'ttl': 42,
            'type': 'DS',
        }

        # new
        value = provider._data_for_DS(rrset)['values'][0]
        self.assertEqual(
            {
                'algorithm': 'two',
                'digest': 'four',
                'digest_type': 'three',
                'key_tag': 'one',
            },
            value,
        )

    def test_records_for_DS_compat(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')

        class DummyRecord:
            _type = 'DS'

            def __init__(self, value):
                self.values = [value]

        class NewFields:
            key_tag = 'key_tag'
            algorithm = 'algorithm'
            digest_type = 'digest_type'
            digest = 'digest'

        new_fields = NewFields()

        # new
        data = provider._records_for_DS(DummyRecord(new_fields))[0]
        self.assertEqual(
            [
                {
                    'content': 'key_tag algorithm digest_type digest',
                    'disabled': False,
                }
            ],
            data,
        )

    def _dynamic_a(self, name='www', default='5.5.5.5'):
        zone = Zone('unit.tests.', [])
        return Record.new(
            zone,
            name,
            {
                'type': 'A',
                'ttl': 60,
                'values': [default],
                'dynamic': {
                    'pools': {
                        'eu': {'values': [{'value': '1.1.1.1'}]},
                        'default': {'values': [{'value': default}]},
                    },
                    'rules': [
                        {'geos': ['EU'], 'pool': 'eu'},
                        {'pool': 'default'},
                    ],
                },
            },
        )

    def test_records_for_dynamic_A(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        record = self._dynamic_a()
        records, _type = provider._records_for_A(record)
        self.assertEqual('LUA', _type)
        self.assertEqual(1, len(records))
        self.assertTrue(records[0]['content'].startswith('A "'))
        self.assertIn('octodns-dynamic:v1:', records[0]['content'])

    def test_records_for_dynamic_CNAME(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'www',
            {
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.example.com.',
                'dynamic': {
                    'pools': {
                        'eu': {'values': [{'value': 'eu.example.com.'}]},
                        'default': {
                            'values': [{'value': 'default.example.com.'}]
                        },
                    },
                    'rules': [
                        {'geos': ['EU'], 'pool': 'eu'},
                        {'pool': 'default'},
                    ],
                },
            },
        )
        records, _type = provider._records_for_CNAME(record)
        self.assertEqual('LUA', _type)
        self.assertTrue(records[0]['content'].startswith('CNAME "'))

    def test_records_for_CNAME_static(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'alias',
            {'type': 'CNAME', 'ttl': 60, 'value': 'target.example.com.'},
        )
        records, _type = provider._records_for_CNAME(record)
        self.assertEqual('CNAME', _type)
        self.assertEqual('target.example.com.', records[0]['content'])

    def test_data_for_LUA_dynamic_marker(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        record = self._dynamic_a()
        records, _ = provider._records_for_A(record)
        rrset = {
            'name': 'www.unit.tests.',
            'type': 'LUA',
            'ttl': 60,
            'records': records,
        }
        data = provider._data_for_LUA(rrset)
        self.assertEqual('A', data['type'])
        self.assertEqual(60, data['ttl'])
        self.assertIn('dynamic', data)
        self.assertEqual(['5.5.5.5'], data['values'])

    def test_data_for_LUA_single_no_marker_falls_back(self):
        # Single-record LUA with a qtype we support but no octodns marker —
        # should fall through to the PowerDnsLuaRecord path.
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        rrset = {
            'name': 'lua.unit.tests.',
            'type': 'LUA',
            'ttl': 60,
            'records': [
                {'content': 'A ";return \'1.2.3.4\'"', 'disabled': False}
            ],
        }
        data = provider._data_for_LUA(rrset)
        self.assertEqual(PowerDnsLuaRecord._type, data['type'])

    def test_data_for_LUA_single_unsupported_qtype_falls_back(self):
        # Single-record LUA for a qtype we don't translate dynamically —
        # should also fall through.
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        rrset = {
            'name': 'lua.unit.tests.',
            'type': 'LUA',
            'ttl': 60,
            'records': [
                {'content': 'TXT "return \'hello\'"', 'disabled': False}
            ],
        }
        data = provider._data_for_LUA(rrset)
        self.assertEqual(PowerDnsLuaRecord._type, data['type'])

    def test_mod_Update_same_rrset_type(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        zone = Zone('unit.tests.', [])
        existing = Record.new(
            zone, 'www', {'type': 'A', 'ttl': 60, 'values': ['1.1.1.1']}
        )
        new = Record.new(
            zone, 'www', {'type': 'A', 'ttl': 60, 'values': ['2.2.2.2']}
        )
        from octodns.record.change import Update

        mod = provider._mod_Update(Update(existing, new))
        self.assertIsInstance(mod, dict)
        self.assertEqual('A', mod['type'])
        self.assertEqual('REPLACE', mod['changetype'])

    def test_mod_Update_rrset_type_change_emits_delete(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        zone = Zone('unit.tests.', [])
        existing = Record.new(
            zone, 'www', {'type': 'A', 'ttl': 60, 'values': ['1.1.1.1']}
        )
        new = self._dynamic_a()
        from octodns.record.change import Update

        mods = provider._mod_Update(Update(existing, new))
        self.assertIsInstance(mods, list)
        self.assertEqual(2, len(mods))
        delete, replace = mods
        self.assertEqual('DELETE', delete['changetype'])
        self.assertEqual('A', delete['type'])
        self.assertEqual('REPLACE', replace['changetype'])
        self.assertEqual('LUA', replace['type'])

    def test_apply_flattens_list_mods(self):
        # Exercise _apply's list-flatten branch via an Update whose backing
        # rrset type changes (static A → dynamic A → LUA rrset).
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        zone = Zone('unit.tests.', [])
        existing = Record.new(
            zone, 'www', {'type': 'A', 'ttl': 60, 'values': ['1.1.1.1']}
        )
        new = self._dynamic_a()
        from octodns.provider.plan import Plan
        from octodns.record.change import Update

        plan = Plan(
            existing=zone,
            desired=zone,
            changes=[Update(existing, new)],
            exists=True,
        )

        captured = {}

        def patch_callback(request, context):
            captured['body'] = loads(request.body)
            return ''

        with requests_mock() as mock:
            mock.patch(ANY, status_code=204, text=patch_callback)
            provider._apply(plan)

        rrsets = captured['body']['rrsets']
        # Expect both a DELETE (for the old A rrset) and a REPLACE (for the
        # new LUA rrset) in the same PATCH.
        types = {(r['changetype'], r['type']) for r in rrsets}
        self.assertIn(('DELETE', 'A'), types)
        self.assertIn(('REPLACE', 'LUA'), types)

    def _config_payload(self, **overrides):
        config = {
            'enable-lua-records': 'shared',
            'launch': 'gmysql,geoip',
            'geoip-database-files': 'mmdb:/etc/powerdns/test.mmdb',
        }
        config.update(overrides)
        return [{'name': k, 'value': v} for k, v in config.items()]

    def test_supports_dynamic_probe_success(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        with requests_mock() as mock:
            mock.get(
                'http://non.existent:8081/api/v1/servers/localhost/config',
                status_code=200,
                json=self._config_payload(),
            )
            self.assertTrue(provider.SUPPORTS_DYNAMIC)
        # Second access is cached — no new request needed.
        self.assertTrue(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_probe_lua_yes(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=200,
                json=self._config_payload(**{'enable-lua-records': 'yes'}),
            )
            self.assertTrue(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_probe_lua_disabled(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=200,
                json=self._config_payload(**{'enable-lua-records': 'no'}),
            )
            self.assertFalse(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_probe_no_geoip(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=200,
                json=self._config_payload(
                    launch='gmysql', **{'geoip-database-files': ''}
                ),
            )
            self.assertFalse(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_probe_geoip_via_database_files(self):
        # launch= doesn't list geoip explicitly, but geoip-database-files is
        # set — still counts as geoip-capable.
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        with requests_mock() as mock:
            mock.get(
                ANY, status_code=200, json=self._config_payload(launch='gmysql')
            )
            self.assertTrue(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_probe_http_error(self):
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        with requests_mock() as mock:
            mock.get(ANY, status_code=401, text='Unauthorized')
            self.assertFalse(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_enable_dynamic_forced_true(self):
        # enable_dynamic=True skips the probe entirely.
        provider = PowerDnsProvider(
            'test', 'non.existent', 'api-key', enable_dynamic=True
        )
        self.assertTrue(provider.SUPPORTS_DYNAMIC)

    def test_supports_dynamic_enable_dynamic_forced_false(self):
        provider = PowerDnsProvider(
            'test', 'non.existent', 'api-key', enable_dynamic=False
        )
        self.assertFalse(provider.SUPPORTS_DYNAMIC)

    def test_dynamic_round_trip_via_rrset(self):
        # End-to-end codegen + parse: build a dynamic A, run it through
        # _records_for_A to produce the rrset content, then hand that rrset
        # back to _data_for_LUA and rebuild a record. The rebuilt record's
        # serialized form must match the original — that's the invariant
        # populate-after-apply relies on.
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        original = self._dynamic_a()
        records, _type = provider._records_for_A(original)
        rrset = {
            'name': original.fqdn,
            'type': _type,
            'ttl': original.ttl,
            'records': records,
        }
        data = provider._data_for_LUA(rrset)
        rebuilt = Record.new(Zone('unit.tests.', []), original.name, data)
        self.assertEqual(original._data(), rebuilt._data())

    def test_data_for_LUA_multi_record_legacy_path(self):
        # Multi-record LUA rrsets (the pre-dynamic PowerDnsLuaRecord use case)
        # are never decoded as dynamic, even if one of the entries happens to
        # look like a marker — the dynamic decoder only runs for single-entry
        # rrsets.
        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        rrset = {
            'name': 'lua.unit.tests.',
            'type': 'LUA',
            'ttl': 60,
            'records': [
                {'content': 'A ";return \'1.2.3.4\'"', 'disabled': False},
                {'content': 'AAAA ";return \'fc00::42\'"', 'disabled': False},
            ],
        }
        data = provider._data_for_LUA(rrset)
        self.assertEqual(PowerDnsLuaRecord._type, data['type'])
        self.assertEqual(2, len(data['values']))

    def test_data_for_LUA_malformed_marker_raises(self):
        # A content entry that starts with the dynamic marker but carries a
        # broken payload must raise ProviderException, not silently fall back
        # to PowerDnsLuaRecord — a corrupt marker is a bug, not a missing one.
        from octodns_powerdns.dynamic import DYNAMIC_MARKER

        provider = PowerDnsProvider('test', 'non.existent', 'api-key')
        broken = f'A ";{DYNAMIC_MARKER}AAAA"'
        rrset = {
            'name': 'www.unit.tests.',
            'type': 'LUA',
            'ttl': 60,
            'records': [{'content': broken, 'disabled': False}],
        }
        with self.assertRaises(ProviderException):
            provider._data_for_LUA(rrset)


class TestPowerDnsLuaRecord(TestCase):
    def test_basics(self):
        zone = Zone('unit.tests.', [])

        # no value(s)
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                zone,
                'lua',
                {'type': PowerDnsLuaRecord._type, 'ttl': 42, 'values': []},
            )
        self.assertIn('at least one value required', ctx.exception.reasons[0])

        # value missing type
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                zone,
                'lua',
                {
                    'type': PowerDnsLuaRecord._type,
                    'ttl': 42,
                    'value': {'script': ''},
                },
            )
        self.assertIn('missing type', ctx.exception.reasons[0])

        # value missing script
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                zone,
                'lua',
                {
                    'type': PowerDnsLuaRecord._type,
                    'ttl': 42,
                    'value': {'type': 'A'},
                },
            )
        self.assertIn('missing script', ctx.exception.reasons[0])

        # valid record with a single value
        lua = Record.new(
            zone,
            'lua',
            {
                'type': PowerDnsLuaRecord._type,
                'ttl': 42,
                'value': {'script': '1.2.3.4', 'type': 'A'},
            },
        )
        self.assertEqual(
            {
                'ttl': 42,
                'value': _PowerDnsLuaValue({'script': '1.2.3.4', 'type': 'A'}),
            },
            lua.data,
        )

        # valid record with a multiple values
        luas = Record.new(
            zone,
            'lua',
            {
                'type': PowerDnsLuaRecord._type,
                'ttl': 42,
                'values': [
                    _PowerDnsLuaValue({'script': '1.2.3.4', 'type': 'A'}),
                    _PowerDnsLuaValue({'script': 'fc00::42', 'type': 'AAAA'}),
                ],
            },
        )
        self.assertEqual(
            {
                'ttl': 42,
                'values': [
                    _PowerDnsLuaValue({'script': '1.2.3.4', 'type': 'A'}),
                    _PowerDnsLuaValue({'script': 'fc00::42', 'type': 'AAAA'}),
                ],
            },
            luas.data,
        )

        # smoke tests
        lua.__repr__()
        hash(lua.values[0])

    def test_legacy_validation_reasons(self):
        import octodns_powerdns.record

        # Save the original _HAS_VALIDATION_REASON
        original = getattr(
            octodns_powerdns.record, '_HAS_VALIDATION_REASON', False
        )
        octodns_powerdns.record._HAS_VALIDATION_REASON = False
        try:
            from octodns_powerdns.record import _PowerDnsLuaValueValidator

            validator = _PowerDnsLuaValueValidator('powerdns-lua-value')
            reasons = validator.validate(
                _PowerDnsLuaValue, [], PowerDnsLuaRecord._type
            )
            self.assertEqual(['at least one value required'], reasons)
        finally:
            # Restore
            octodns_powerdns.record._HAS_VALIDATION_REASON = original

    def test_lua_validate(self):
        val = {'type': 'A', 'script': ''}
        # single value
        self.assertFalse(_validate_lua(val))
        # tuple of values
        self.assertFalse(_validate_lua((val)))
        # list of values
        self.assertFalse(_validate_lua([val, val]))

        # list w/a bad value
        got = _validate_lua([val, {}])
        self.assertEqual(['missing type', 'missing script'], got)

    def test_encode_zone_name(self):
        for expected, value in (
            ('unit.tests.', 'unit.tests.'),
            ('another_one.unit.tests.', 'another_one.unit.tests.'),
            ('128=2F26.2.0.192.in-addr.arpa.', '128/26.2.0.192.in-addr.arpa.'),
        ):
            self.assertEqual(expected, _encode_zone_name(value))


SERVER_URL = 'http://non.existent:8081/api/v1/servers/localhost'

# octoDNS core's DNSSEC support, unreleased at the time of writing
CORE_SUPPORTS_DNSSEC = hasattr(BaseProvider, '_dnssec_state')

# TODO(dnssec): remove this stand-in once octodns core with DNSSEC support is released
if hasattr(Plan, 'dnssec_meta'):
    DnssecPlan = Plan
else:

    class DnssecPlan(Plan):
        # stands in for core's Plan.dnssec_meta so that the apply tests run
        # against octoDNS releases without it
        @property
        def dnssec_meta(self):
            config = getattr(self.desired, 'dnssec', {})
            if not isinstance(config.get('enabled'), bool):
                return None
            dnssec = (self.meta or {}).get('dnssec')
            if dnssec and dnssec.get('operations'):
                return {'dnssec': dnssec}
            return None


def _dnssec_zone(name, enabled):
    # set after creation, octoDNS releases without DNSSEC support don't take
    # a dnssec argument
    zone = Zone(name, [])
    zone.dnssec = {'enabled': enabled}
    return zone


CRYPTOKEYS_SIGNED = [
    {
        'active': True,
        'algorithm': 'ECDSAP256SHA256',
        'bits': 256,
        'dnskey': '257 3 13 atqoxDQl6XShuk+846YXWpZWy4pMTj0l4Brq5rC5ztx4g6F9MjZwyUAouLZ7zQAIR3qGUvx6g3Bi18braxxmFQ==',
        'ds': [
            '53774 13 1 457d1d8d506ba2d0f8e779ad78fceb225d9c237b',
            '53774 13 2 3c4d2304852c2c5a6379227adcd2c347c36b01d856fb7c375066b8c327eaeaaf',
            '53774 13 4 53b4ec8942b97b7776e6ff516b599586e41eb5efdcd83a7665bdf0f181ce7bcf26df7a391d23a45adee2efe82bbe9afe',
        ],
        'flags': 257,
        'id': 1,
        'keytype': 'csk',
        'published': True,
        'type': 'Cryptokey',
    }
]

OTHER_KSK_DNSKEY = '257 3 13 nqQF9BXMyucxPtX2rcGiptc0mMUKtp+7cP9gYP5s24xYVhH5V7/FI8WuVYjB+MEf8xXKR/qQnenq7C5XihwvAw=='

ZSK_DNSKEY = '256 3 13 nqQF9BXMyucxPtX2rcGiptc0mMUKtp+7cP9gYP5s24xYVhH5V7/FI8WuVYjB+MEf8xXKR/qQnenq7C5XihwvAw=='

# leaves a cryptokey field out of a test fixture
MISSING = object()

NO_BACKEND_ERROR = (
    "No backend was able to secure 'p.test.', most likely because no "
    "DNSSECcapable backends are loaded, or because the backends have DNSSEC "
    "disabled. Check your configuration."
)


class TestPowerDnsProviderDnssec(TestCase):
    def _provider(self, **kwargs):
        return PowerDnsProvider('test', 'non.existent', 'api-key', **kwargs)

    def _version(self, mock, version='4.9.20'):
        mock.get(SERVER_URL, status_code=200, json={'version': version})

    def _config(self, mock, **settings):
        mock.get(
            f'{SERVER_URL}/config',
            status_code=200,
            json=[
                {'name': k, 'type': 'ConfigSetting', 'value': v}
                for k, v in settings.items()
            ],
        )

    def _zone_url(self, name='unit.tests.'):
        return f'{SERVER_URL}/zones/{_encode_zone_name(name)}'

    def test_supports_dnssec(self):
        provider = self._provider()
        self.assertTrue(provider.SUPPORTS_DNSSEC)

    def test_is_zone_not_found(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])

        def err(status, text):
            with requests_mock() as mock:
                mock.get(ANY, status_code=status, text=text)
                try:
                    provider._get('foo')
                except HTTPError as e:
                    return e

        with requests_mock() as mock:
            self._version(mock, '4.9.20')
            self.assertTrue(provider._is_zone_not_found(err(404, '')))
            self.assertFalse(provider._is_zone_not_found(err(500, '')))
            self.assertFalse(
                provider._is_zone_not_found(
                    err(422, dumps({'error': 'Could not find domain x'}))
                )
            )

        legacy = self._provider()
        with requests_mock() as mock:
            self._version(mock, '4.1.0')
            self.assertTrue(
                legacy._is_zone_not_found(
                    err(
                        422,
                        dumps(
                            {'error': 'Could not find domain \'unit.tests.\''}
                        ),
                    )
                )
            )
            self.assertFalse(
                legacy._is_zone_not_found(
                    err(422, dumps({'error': 'something else'}))
                )
            )
            self.assertFalse(legacy._is_zone_not_found(err(404, '')))

            # and the legacy path is what _dnssec_keys / _dnssec_state use
            mock.get(
                f'{self._zone_url()}/cryptokeys',
                status_code=422,
                json={'error': "Could not find domain 'unit.tests.'"},
            )
            self.assertEqual([], legacy._dnssec_keys(zone))

    def _cryptokey(self, dnskey, keytype, active=True, published=True, id=1):
        key = {
            'active': active,
            'algorithm': 'ECDSAP256SHA256',
            'bits': 256,
            'dnskey': dnskey,
            'flags': int(dnskey.split(' ', 1)[0]),
            'id': id,
            'keytype': keytype,
            'type': 'Cryptokey',
        }
        if published is not MISSING:
            key['published'] = published
        return key

    def _presigned(self, mock, name='unit.tests.', presigned=False):
        # the zone object doesn't report presigned, the metadata does
        mock.get(
            f'{self._zone_url(name)}/metadata/PRESIGNED',
            status_code=200,
            json={
                'kind': 'PRESIGNED',
                'metadata': ['1'] if presigned else [],
                'type': 'Metadata',
            },
        )

    def _mock_keys(self, mock, cryptokeys, name='unit.tests.', presigned=False):
        mock.get(
            f'{self._zone_url(name)}/cryptokeys',
            status_code=200,
            json=cryptokeys,
        )
        self._presigned(mock, name, presigned)

    def _keys(self, provider, zone, cryptokeys, presigned=False):
        with requests_mock() as mock:
            self._version(mock)
            self._mock_keys(mock, cryptokeys, presigned=presigned)
            return provider._dnssec_keys(zone)

    def test_dnssec_keys(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        # only the DNSKEY, PowerDNS's DS, role and state, no key tags or
        # other fields
        self.assertEqual(
            [
                {
                    'dnskey': CRYPTOKEYS_SIGNED[0]['dnskey'],
                    'ds': CRYPTOKEYS_SIGNED[0]['ds'],
                    'role': 'csk',
                    'state': 'active',
                }
            ],
            self._keys(provider, zone, CRYPTOKEYS_SIGNED),
        )

    def test_dnssec_keys_states(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        ksk = OTHER_KSK_DNSKEY
        for active, published, expected in (
            (True, True, 'active'),
            # PowerDNS can't tell pre-published from left over
            (False, True, 'retired'),
            # not in the DNSKEY RRset, whether or not it signs
            (False, False, 'unpublished'),
            (True, False, 'unpublished'),
            (None, False, 'unpublished'),
            # before 4.3 there's no published and every key was published
            (True, MISSING, 'active'),
            (False, MISSING, 'retired'),
            # flags that can't be interpreted
            (None, True, None),
            (True, None, None),
        ):
            cryptokey = self._cryptokey(ksk, 'ksk', active, published)
            if active is None:
                del cryptokey['active']
            # the zone's signing with another key
            keys = self._keys(provider, zone, [cryptokey] + CRYPTOKEYS_SIGNED)
            self.assertEqual(2, len(keys))
            self.assertEqual(
                expected, keys[0].get('state'), (active, published)
            )
            self.assertEqual(
                expected is not None, 'state' in keys[0], (active, published)
            )

    def test_dnssec_keys_not_signing(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        inactive = dict(CRYPTOKEYS_SIGNED[0], active=False)
        with requests_mock() as mock:
            self._version(mock)
            # leftover keys on a zone that isn't signing
            self._mock_keys(mock, [inactive])
            self.assertEqual([], provider._dnssec_keys(zone))
            self.assertFalse(
                [r for r in mock.request_history if 'presigned' in r.path]
            )
        # a presigned zone is signed by its primary, not with PowerDNS's keys
        self.assertEqual(
            [], self._keys(provider, zone, CRYPTOKEYS_SIGNED, presigned=True)
        )

    def test_dnssec_keys_roles_and_skipped(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        ksk = CRYPTOKEYS_SIGNED[0]['dnskey']
        cryptokeys = [
            self._cryptokey(ZSK_DNSKEY, 'zsk', id=2),
            self._cryptokey(ksk, 'ksk'),
            # a keytype outside the contract is left for core to infer
            self._cryptokey(ksk, 'something-new', id=3),
            # no public key, nothing to report
            dict(self._cryptokey(ksk, 'ksk', id=4), dnskey=''),
        ]
        del cryptokeys[3]['dnskey']
        cryptokeys.append(dict(self._cryptokey(ksk, 'ksk', id=5), dnskey=''))
        self.assertEqual(
            [
                {'dnskey': ZSK_DNSKEY, 'role': 'zsk', 'state': 'active'},
                {'dnskey': ksk, 'role': 'ksk', 'state': 'active'},
                {'dnskey': ksk, 'state': 'active'},
            ],
            self._keys(provider, zone, cryptokeys),
        )

    def test_dnssec_keys_empty_and_errors(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        url = f'{self._zone_url()}/cryptokeys'
        with requests_mock() as mock:
            self._version(mock)
            mock.get(url, status_code=200, json=[])
            self.assertEqual([], provider._dnssec_keys(zone))

            mock.get(url, status_code=404, text='Not Found')
            self.assertEqual([], provider._dnssec_keys(zone))

            mock.get(url, status_code=500, text='boom')
            with self.assertRaises(HTTPError):
                provider._dnssec_keys(zone)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_dnssec_keys_core(self):
        # the result passes core's validation, which adds key tags and DS
        provider = self._provider()
        # CRYPTOKEYS_SIGNED's DS records came from PowerDNS for probe.test.
        zone = Zone('probe.test.', [])
        cryptokeys = [
            self._cryptokey(ZSK_DNSKEY, 'zsk', id=2),
            self._cryptokey(OTHER_KSK_DNSKEY, 'ksk', False, False, id=3),
        ] + CRYPTOKEYS_SIGNED
        with requests_mock() as mock:
            self._version(mock)
            self._mock_keys(mock, cryptokeys, zone.name)
            keys = provider.dnssec_keys(zone)
        self.assertEqual(
            [('csk', 'active'), ('ksk', 'unpublished'), ('zsk', 'active')],
            [(k['role'], k['state']) for k in keys],
        )
        self.assertEqual([53774, 62587], [k['key_tag'] for k in keys[:2]])
        # PowerDNS's own SHA-256 DS for the key
        self.assertEqual(
            [CRYPTOKEYS_SIGNED[0]['ds'][1]],
            [ds.to_rdata_text() for ds in keys[0]['ds']],
        )
        self.assertEqual([], keys[2]['ds'])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_dnssec_keys_core_ds_mismatch(self):
        # PowerDNS's DS records are passed along for core to check, these
        # are for probe.test. so they don't match the key in unit.tests.
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        with requests_mock() as mock:
            self._version(mock)
            self._mock_keys(mock, CRYPTOKEYS_SIGNED)
            with self.assertRaises(ProviderException):
                provider.dnssec_keys(zone)

    def _zone_json(self, **kwargs):
        data = loads(EMPTY_TEXT)
        data.update(kwargs)
        return data

    def _mock_state(
        self, mock, name='unit.tests.', keys=None, presigned=False, **zone
    ):
        url = self._zone_url(name)
        mock.get(url, status_code=200, json=self._zone_json(**zone))
        mock.get(f'{url}/cryptokeys', status_code=200, json=keys or [])
        # the zone object doesn't report presigned, the metadata does
        mock.get(
            f'{url}/metadata/PRESIGNED',
            status_code=200,
            json={
                'kind': 'PRESIGNED',
                'metadata': ['1'] if presigned else [],
                'type': 'Metadata',
            },
        )
        return url

    def _cryptokey_gets(self, mock):
        return [
            r
            for r in mock.request_history
            if r.method == 'GET' and r.path.endswith('/cryptokeys')
        ]

    def test_dnssec_state(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        inactive = dict(CRYPTOKEYS_SIGNED[0], active=False)
        with requests_mock() as mock:
            self._version(mock)

            # unsigned, no keys
            self._mock_state(mock, dnssec=False)
            state = provider._dnssec_state(zone)
            self.assertEqual(
                {
                    'signing': False,
                    'provider_state': 'dnssec=false, presigned=false, '
                    'active_keys=0, inactive_keys=0',
                },
                state,
            )

            # signed, one active key
            self._mock_state(mock, keys=CRYPTOKEYS_SIGNED, dnssec=True)
            state = provider._dnssec_state(zone)
            self.assertEqual(
                {
                    'signing': True,
                    'provider_state': 'dnssec=true, presigned=false, '
                    'active_keys=1, inactive_keys=0',
                },
                state,
            )

            # unsigned with a leftover inactive key
            self._mock_state(mock, keys=[inactive], dnssec=False)
            state = provider._dnssec_state(zone)
            self.assertFalse(state['signing'])
            self.assertIn('inactive_keys=1', state['provider_state'])
            self.assertIn('active_keys=0', state['provider_state'])

            # missing dnssec key in the zone
            data = self._zone_json()
            del data['dnssec']
            url = self._zone_url()
            mock.get(url, status_code=200, json=data)
            self.assertFalse(provider._dnssec_state(zone)['signing'])

            # presigned, PowerDNS serves its primary's signatures and isn't
            # signing it, whether or not it holds keys
            for dnssec, keys in ((False, None), (True, CRYPTOKEYS_SIGNED)):
                self._mock_state(mock, keys=keys, dnssec=dnssec, presigned=True)
                state = provider._dnssec_state(zone)
                self.assertEqual(['provider_state', 'signing'], sorted(state))
                self.assertFalse(state['signing'])
                self.assertIn('presigned=true', state['provider_state'])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_dnssec_state_ignores_zone_dnssec(self):
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock)
            self._mock_state(mock, keys=CRYPTOKEYS_SIGNED, dnssec=True)
            states = [
                provider._dnssec_state(Zone('unit.tests.', [], dnssec=dnssec))
                for dnssec in ({'enabled': True}, {'enabled': False}, {})
            ]
        self.assertEqual(states[0], states[1])
        self.assertEqual(states[0], states[2])
        self.assertTrue(states[0]['signing'])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_dnssec_state_normalizes(self):
        # every state _dnssec_state reports is valid as far as core's concerned
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        inactive = dict(CRYPTOKEYS_SIGNED[0], active=False)
        with requests_mock() as mock:
            self._version(mock)
            mock.get(self._zone_url(), status_code=404, text='Not Found')
            states = [provider._dnssec_state(zone)]
            for keys, zone_data in (
                (None, {'dnssec': False}),
                (CRYPTOKEYS_SIGNED, {'dnssec': True}),
                ([inactive], {'dnssec': False}),
                (None, {'dnssec': False, 'presigned': True}),
            ):
                self._mock_state(mock, keys=keys, **zone_data)
                states.append(provider._dnssec_state(zone))
        for state in states:
            normalized = provider._dnssec_normalize_state(zone, state)
            self.assertEqual(state['signing'], normalized['signing'])
            self.assertIsInstance(normalized['signing'], bool)

    def test_dnssec_operations(self):
        # core's default sequence is patched in so this runs without core's
        # DNSSEC support, the plan tests cover the real thing
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        state = {'signing': False}
        with requests_mock() as mock:
            self._version(mock)
            self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'no'})
            for operations in ([], ['stop_signing']):
                with patch.object(
                    BaseProvider,
                    '_dnssec_operations',
                    create=True,
                    return_value=operations,
                ) as base:
                    self.assertEqual(
                        operations,
                        provider._dnssec_operations(zone, state, False),
                    )
                    base.assert_called_once_with(zone, state, False)
            # no capability check unless enabling
            self.assertFalse(
                [r for r in mock.request_history if r.path.endswith('/config')]
            )

            with patch.object(
                BaseProvider,
                '_dnssec_operations',
                create=True,
                return_value=['enable'],
            ):
                with self.assertRaises(ProviderException) as ctx:
                    provider._dnssec_operations(zone, state, True)
                self.assertIn('no DNSSEC-capable backend', str(ctx.exception))

                provider._dnssec_capable = None
                self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'yes'})
                self.assertEqual(
                    ['enable'], provider._dnssec_operations(zone, state, True)
                )

    def test_dnssec_state_missing_zone(self):
        zone = Zone('unit.tests.', [])
        url = self._zone_url()
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock, '4.9.20')
            mock.get(url, status_code=404, text='Not Found')
            state = provider._dnssec_state(zone)
            self.assertEqual({'signing': False}, state)
            self.assertEqual([], self._cryptokey_gets(mock))

        legacy = self._provider()
        with requests_mock() as mock:
            self._version(mock, '4.1.0')
            mock.get(
                url,
                status_code=422,
                json={'error': "Could not find domain 'unit.tests.'"},
            )
            self.assertEqual({'signing': False}, legacy._dnssec_state(zone))
            self.assertEqual([], self._cryptokey_gets(mock))

    def test_dnssec_state_errors(self):
        provider = self._provider()
        zone = Zone('unit.tests.', [])
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.get(url, status_code=500, text='boom')
            with self.assertRaises(HTTPError):
                provider._dnssec_state(zone)

            mock.get(url, status_code=200, json=self._zone_json())
            mock.get(f'{url}/metadata/PRESIGNED', status_code=500, text='boom')
            with self.assertRaises(HTTPError):
                provider._dnssec_state(zone)

            # the zone went away between reads, it isn't presigned
            mock.get(f'{url}/metadata/PRESIGNED', status_code=404, text='')
            mock.get(f'{url}/cryptokeys', status_code=200, json=[])
            self.assertIn(
                'presigned=false',
                provider._dnssec_state(zone)['provider_state'],
            )

            # the key counts are only for display, errors reading them are
            # logged and the counts are unknown
            for kwargs in (
                {'status_code': 500, 'text': 'boom'},
                {'status_code': 200, 'text': 'not json'},
            ):
                self._mock_state(mock, keys=CRYPTOKEYS_SIGNED, dnssec=True)
                mock.get(f'{url}/cryptokeys', **kwargs)
                with self.assertLogs(provider.log, 'WARNING') as logs:
                    state = provider._dnssec_state(zone)
                self.assertEqual(
                    {
                        'signing': True,
                        'provider_state': 'dnssec=true, presigned=false, '
                        'active_keys=unknown, inactive_keys=unknown',
                    },
                    state,
                )
                self.assertIn('unable to read the DNSSEC keys', logs.output[0])

    def _plan(self, provider, mock, enabled, signed=False, **zone):
        name = 'xunit.tests.'
        keys = CRYPTOKEYS_SIGNED if signed else []
        self._mock_state(mock, name, keys=keys, dnssec=signed, **zone)
        desired = Zone(name, [], dnssec={'enabled': enabled})
        return provider.plan(desired)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_plan_enable(self):
        provider = self._provider()
        zone = Zone('xunit.tests.', [])
        with requests_mock() as mock:
            self._version(mock)
            self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'yes'})
            plan = self._plan(provider, mock, True)
            raw = provider._dnssec_state(zone)
        state = provider._dnssec_normalize_state(zone, raw)
        self.assertEqual([], plan.changes)
        self.assertEqual(
            {
                'dnssec': {
                    'state': state,
                    'enabled': True,
                    'operations': ['enable'],
                }
            },
            plan.meta,
        )
        self.assertFalse(state['signing'])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_plan_disable(self):
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock)
            plan = self._plan(provider, mock, False, signed=True)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])
        self.assertFalse(plan.meta['dnssec']['enabled'])
        self.assertTrue(plan.meta['dnssec']['state']['signing'])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_plan_already_in_desired_state(self):
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock)
            self.assertIsNone(self._plan(provider, mock, True, signed=True))
            self.assertIsNone(self._plan(provider, mock, False))

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_plan_presigned(self):
        with requests_mock() as mock:
            self._version(mock)
            # enabling is refused, PowerDNS can't sign a presigned zone
            provider = self._provider()
            with self.assertRaises(SupportsException) as ctx:
                self._plan(provider, mock, True, presigned=True)
            self.assertIn('is presigned', str(ctx.exception))

            provider = self._provider(strict_supports=False)
            with self.assertLogs(provider.log, 'WARNING') as logs:
                self.assertIsNone(
                    self._plan(provider, mock, True, presigned=True)
                )
            self.assertTrue(any('is presigned' in o for o in logs.output))

            # disabling has nothing to do, it isn't signing
            mock.reset_mock()
            provider = self._provider()
            self.assertIsNone(
                self._plan(provider, mock, False, signed=True, presigned=True)
            )
            # and doesn't need the presigned check up front
            self.assertEqual(
                1,
                len([r for r in mock.request_history if 'presigned' in r.path]),
            )

    def test_process_desired_zone_presigned(self):
        # runs without core's DNSSEC support, the zone's dnssec config is set
        # by hand
        def process(dnssec, presigned, strict=True):
            provider = self._provider(strict_supports=strict)
            desired = Zone('unit.tests.', [])
            desired.dnssec = dnssec
            with requests_mock() as mock:
                self._version(mock)
                self._presigned(mock, presigned=presigned)
                return provider._process_desired_zone(desired).dnssec

        self.assertEqual({'enabled': True}, process({'enabled': True}, False))
        self.assertEqual({'enabled': False}, process({'enabled': False}, True))
        self.assertEqual({}, process({}, True))
        self.assertEqual({}, process({'enabled': True}, True, strict=False))
        with self.assertRaises(SupportsException):
            process({'enabled': True}, True)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_plan_enable_not_capable(self):
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock)
            self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'no'})
            with self.assertRaises(ProviderException) as ctx:
                self._plan(provider, mock, True)
        msg = str(ctx.exception)
        self.assertIn('xunit.tests.', msg)
        self.assertIn('no DNSSEC-capable backend', msg)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_capability_not_probed_when_unneeded(self):
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock)
            self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'no'})
            # already enabled, no probe
            self.assertIsNone(self._plan(provider, mock, True, signed=True))
            # disabling, no probe
            self.assertIsNotNone(self._plan(provider, mock, False, signed=True))
            self.assertFalse(
                [r for r in mock.request_history if r.path.endswith('/config')]
            )
            self.assertIsNone(provider._dnssec_capable)

    def test_capability_probe_failure_assumes_capable(self):
        with requests_mock() as mock:
            self._version(mock)
            mock.get(f'{SERVER_URL}/config', status_code=500, text='boom')
            provider = self._provider()
            self.assertTrue(provider.dnssec_capable)

        with requests_mock() as mock:
            self._version(mock)
            mock.get(f'{SERVER_URL}/config', status_code=200, text='not json')
            provider = self._provider()
            self.assertTrue(provider.dnssec_capable)

    def test_capability_memoized(self):
        provider = self._provider()
        with requests_mock() as mock:
            self._version(mock)
            self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'yes'})
            self.assertTrue(provider.dnssec_capable)
            self.assertTrue(provider.dnssec_capable)
            configs = [
                r for r in mock.request_history if r.path.endswith('/config')
            ]
            self.assertEqual(1, len(configs))

    def test_capability_backends(self):
        def capable(**settings):
            provider = self._provider()
            with requests_mock() as mock:
                self._version(mock)
                self._config(mock, **settings)
                return provider.dnssec_capable

        self.assertTrue(capable(launch='gmysql', **{'gmysql-dnssec': 'yes'}))
        self.assertFalse(capable(launch='gmysql', **{'gmysql-dnssec': 'no'}))
        # PowerDNS treats anything but no and off as on
        for value in ('true', 'on', '1', ''):
            self.assertTrue(
                capable(launch='gmysql', **{'gmysql-dnssec': value}), value
            )
        self.assertFalse(capable(launch='gmysql', **{'gmysql-dnssec': 'off'}))
        self.assertFalse(capable(launch='gmysql'))
        # named instance
        self.assertTrue(
            capable(
                launch='gmysql:two',
                **{'gmysql-dnssec': 'no', 'gmysql-two-dnssec': 'yes'},
            )
        )
        self.assertFalse(
            capable(
                launch='gmysql:two',
                **{'gmysql-dnssec': 'yes', 'gmysql-two-dnssec': 'no'},
            )
        )
        # geoip
        self.assertTrue(
            capable(launch='geoip', **{'geoip-dnssec-keydir': '/var/lib/keys'})
        )
        self.assertFalse(capable(launch='geoip', **{'geoip-dnssec-keydir': ''}))
        self.assertFalse(capable(launch='geoip'))
        # bind
        self.assertTrue(
            capable(launch='bind', **{'bind-dnssec-db': '/var/db.sqlite'})
        )
        self.assertFalse(capable(launch='bind'))
        # unknown backends are assumed capable
        self.assertTrue(capable(launch='lmdb'))
        # any one capable backend is enough
        self.assertTrue(
            capable(
                launch='geoip,gmysql',
                **{'gmysql-dnssec': 'yes', 'default-ksk-algorithm': 'ecdsa256'},
            )
        )
        # empty entries are skipped
        self.assertTrue(
            capable(launch=' , gmysql,', **{'gmysql-dnssec': 'yes'})
        )
        # none capable, including nothing launched at all
        self.assertFalse(
            capable(launch='gmysql,geoip', **{'gmysql-dnssec': 'no'})
        )
        self.assertFalse(capable(launch=''))
        self.assertFalse(capable())

    def _apply_plan(self, provider, operations, desired=None):
        # dnssec_meta needs the desired zone to configure dnssec.enabled
        enabled = 'stop_signing' not in operations
        zone = desired or Zone('unit.tests.', [])
        zone.dnssec = {'enabled': enabled}
        return DnssecPlan(
            existing=zone,
            desired=zone,
            changes=[],
            exists=True,
            meta={
                'dnssec': {
                    'state': {'signing': not enabled},
                    'enabled': enabled,
                    'operations': operations,
                }
            },
        )

    def _api_history(self, mock):
        return [
            (r.method, r.path.split('/localhost')[1])
            for r in mock.request_history
            if '/zones' in r.path
        ]

    def test_apply_enable(self):
        provider = self._provider(notify=True)
        plan = self._apply_plan(provider, ['enable'])
        url = self._zone_url()
        path = url.split('8081')[1].lower().split('/localhost')[1]
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(url, status_code=204)
            mock.put(f'{url}/notify', status_code=200)
            # core's _dnssec_log_ds, created so this runs on cores without it
            with patch.object(
                provider, '_dnssec_log_ds', create=True
            ) as log_ds:
                log_ds.side_effect = lambda zone: self.assertEqual(
                    3, len(self._api_history(mock))
                )
                provider._apply(plan)
            history = self._api_history(mock)
            put = [r for r in mock.request_history if r.method == 'PUT'][0]
        # records, then signing, then notify, then the DS are logged
        self.assertEqual(
            [('PATCH', path), ('PUT', path), ('PUT', f'{path}/notify')], history
        )
        self.assertEqual({'dnssec': True}, loads(put.body))
        log_ds.assert_called_once_with(plan.desired)

    def test_apply_enable_creates_zone_first(self):
        provider = self._provider()
        plan = self._apply_plan(provider, ['enable'])
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=404, text='Not Found')
            mock.post(f'{SERVER_URL}/zones', status_code=201, json={})
            mock.put(url, status_code=204)
            with patch.object(provider, '_dnssec_log_ds', create=True):
                provider._apply(plan)
            order = [
                r.method
                for r in mock.request_history
                if r.path.startswith('/api/v1/servers/localhost/zones')
            ]
        self.assertEqual(['PATCH', 'POST', 'PUT'], order)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_apply_enable_logs_ds(self):
        provider = self._provider()
        # CRYPTOKEYS_SIGNED's DS records came from PowerDNS for probe.test.
        zone = Zone('probe.test.', [])
        plan = self._apply_plan(provider, ['enable'], desired=zone)
        url = self._zone_url(zone.name)
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(url, status_code=204)
            # core reads the state before logging the DS
            self._mock_state(
                mock, zone.name, keys=CRYPTOKEYS_SIGNED, dnssec=True
            )
            with self.assertLogs(provider.log, 'INFO') as logs:
                provider._apply(plan)
        output = '\n'.join(logs.output)
        # PowerDNS's SHA-256 DS, computed by core
        self.assertIn(CRYPTOKEYS_SIGNED[0]['ds'][1], output)
        self.assertNotIn(CRYPTOKEYS_SIGNED[0]['ds'][0], output)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_apply_enable_key_report_failure(self):
        provider = self._provider(notify=True)
        plan = self._apply_plan(provider, ['enable'])
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(url, status_code=204)
            mock.put(f'{url}/notify', status_code=200)
            mock.get(f'{url}/cryptokeys', status_code=500, text='boom')
            with self.assertLogs(provider.log, 'WARNING') as logs:
                provider._apply(plan)
            methods = [
                (r.method, r.path.endswith('/notify'))
                for r in mock.request_history
                if '/zones' in r.path
            ]
        self.assertEqual(
            [('PATCH', False), ('PUT', False), ('PUT', True), ('GET', False)],
            methods,
        )
        self.assertTrue(any('DS records not logged' in o for o in logs.output))

    def test_apply_notify_order(self):
        from octodns.record import Create

        provider = self._provider(notify=True)
        zone = _dnssec_zone('unit.tests.', False)
        record = Record.new(
            zone, 'www', {'type': 'A', 'ttl': 60, 'value': '192.0.2.1'}
        )
        zone.add_record(record)
        plan = DnssecPlan(
            existing=Zone('unit.tests.', []),
            desired=zone,
            changes=[Create(record)],
            exists=True,
            meta={
                'dnssec': {
                    'state': {'signing': True},
                    'enabled': False,
                    'operations': ['stop_signing'],
                }
            },
        )
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(f'{url}/notify', status_code=200)

            # the record changes are notified before the signing change and
            # again after it, it changes the zone too
            mock.put(url, status_code=204)
            provider._apply(plan)
            self.assertEqual(
                ['PATCH', 'notify', 'PUT', 'notify'],
                [
                    'notify' if r.path.endswith('/notify') else r.method
                    for r in mock.request_history
                    if '/zones' in r.path
                ],
            )

            # a failed signing change doesn't keep the record changes from
            # the secondaries
            mock.reset_mock()
            mock.put(url, status_code=500, text='boom')
            with self.assertRaises(HTTPError):
                provider._apply(plan)
            self.assertEqual(
                ['PATCH', 'notify', 'PUT'],
                [
                    'notify' if r.path.endswith('/notify') else r.method
                    for r in mock.request_history
                    if '/zones' in r.path
                ],
            )

    def test_apply_stop_signing(self):
        provider = self._provider()
        plan = self._apply_plan(provider, ['stop_signing'])
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(url, status_code=204)
            with self.assertLogs(provider.log, 'WARNING') as logs:
                provider._apply(plan)
            puts = [r for r in mock.request_history if r.method == 'PUT']
            gets = self._cryptokey_gets(mock)
        self.assertEqual(1, len(puts))
        self.assertEqual({'dnssec': False}, loads(puts[0].body))
        self.assertEqual([], gets)
        self.assertTrue(any('disabling DNSSEC' in o for o in logs.output))

    def test_apply_without_dnssec_meta(self):
        from types import SimpleNamespace

        provider = self._provider()
        zone = Zone('unit.tests.', [])
        url = self._zone_url()
        plans = [
            SimpleNamespace(desired=zone, changes=[], exists=True),
            SimpleNamespace(desired=zone, changes=[], exists=True, meta=None),
        ]
        # operations in meta are ignored when the desired zone has no DNSSEC
        # config, or there are none
        operations = {
            'dnssec': {
                'state': {'signing': False},
                'enabled': True,
                'operations': ['enable'],
            }
        }
        for meta, desired in (
            ({}, zone),
            ({'other': True}, zone),
            (operations, zone),
            (
                {'dnssec': dict(operations['dnssec'], operations=[])},
                _dnssec_zone('unit.tests.', True),
            ),
        ):
            plans.append(
                DnssecPlan(
                    existing=zone,
                    desired=desired,
                    changes=[],
                    exists=True,
                    meta=meta,
                )
            )
        for plan in plans:
            with requests_mock() as mock:
                self._version(mock)
                mock.patch(url, status_code=204)
                mock.put(ANY, status_code=204)
                provider._apply(plan)
                self.assertEqual(
                    ['PATCH'],
                    [
                        r.method
                        for r in mock.request_history
                        if '/zones' in r.path
                    ],
                )

    def test_apply_unsupported_operation(self):
        provider = self._provider()
        plan = self._apply_plan(provider, ['withdraw_ds'])
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(ANY, status_code=204)
            with self.assertRaises(ProviderException) as ctx:
                provider._apply(plan)
            self.assertEqual(
                [], [r for r in mock.request_history if r.method == 'PUT']
            )
        self.assertIn('withdraw_ds', str(ctx.exception))

    def test_apply_enable_no_backend(self):
        provider = self._provider()
        plan = self._apply_plan(provider, ['enable'])
        url = self._zone_url()
        with requests_mock() as mock:
            self._version(mock)
            mock.patch(url, status_code=204)
            mock.put(url, status_code=422, json={'error': NO_BACKEND_ERROR})
            with self.assertRaises(ProviderException) as ctx:
                provider._apply(plan)
        msg = str(ctx.exception)
        self.assertIn('unit.tests.', msg)
        self.assertIn('No backend was able to secure', msg)

    def test_apply_dnssec_other_errors(self):
        provider = self._provider()
        plan = self._apply_plan(provider, ['enable'])
        url = self._zone_url()
        for status, body in (
            (500, {'error': 'boom'}),
            (422, {'error': 'something else'}),
        ):
            with requests_mock() as mock:
                self._version(mock)
                mock.patch(url, status_code=204)
                mock.put(url, status_code=status, json=body)
                with self.assertRaises(HTTPError):
                    provider._apply(plan)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not CORE_SUPPORTS_DNSSEC, 'octoDNS core without DNSSEC support')
    def test_plan_and_apply_end_to_end(self):
        provider = self._provider(notify=True)
        url = self._zone_url('xunit.tests.')
        with requests_mock() as mock:
            self._version(mock)
            self._config(mock, launch='gmysql', **{'gmysql-dnssec': 'yes'})
            plan = self._plan(provider, mock, True)
            self.assertEqual(['enable'], plan.meta['dnssec']['operations'])

            mock.patch(url, status_code=204)
            mock.put(url, status_code=204)
            mock.put(f'{url}/notify', status_code=200)
            provider.apply(plan)
            puts = [r for r in mock.request_history if r.method == 'PUT']
        self.assertEqual(2, len(puts))
        self.assertEqual({'dnssec': True}, loads(puts[0].body))
        self.assertTrue(puts[1].path.endswith('/notify'))
