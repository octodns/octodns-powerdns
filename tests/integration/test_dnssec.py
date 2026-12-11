#
# Integration tests for DNSSEC signing against a real PowerDNS server. They're
# skipped unless POWERDNS_INTEGRATION_HOST is set; run them with
# ./script/integration, which starts a server and sets it.
#

from os import environ
from unittest import TestCase, skipUnless

from dns.dnssec import key_id
from dns.message import make_query
from dns.query import udp
from dns.rdatatype import DNSKEY, RRSIG
from requests import HTTPError

from octodns.record import Record
from octodns.zone import Zone

from octodns_powerdns import PowerDnsProvider

HOST = environ.get('POWERDNS_INTEGRATION_HOST')
ZONE_NAME = 'dnssec-integration.test.'


@skipUnless(HOST, 'POWERDNS_INTEGRATION_HOST is not set')
class TestPowerDnsDnssecIntegration(TestCase):
    def setUp(self):
        self.dns_port = int(environ['POWERDNS_INTEGRATION_DNS_PORT'])
        self.provider = PowerDnsProvider(
            'integration',
            HOST,
            environ['POWERDNS_INTEGRATION_API_KEY'],
            port=environ['POWERDNS_INTEGRATION_API_PORT'],
            strict_supports=True,
        )
        self._delete_zone()

    def tearDown(self):
        self._delete_zone()

    def _delete_zone(self):
        try:
            self.provider._request('DELETE', f'zones/{ZONE_NAME}')
        except HTTPError as e:
            if e.response.status_code != 404:
                raise

    def _desired(self, enabled):
        zone = Zone(ZONE_NAME, [], dnssec={'enabled': enabled})
        zone.add_record(
            Record.new(
                zone, 'www', {'type': 'A', 'ttl': 60, 'value': '192.0.2.1'}
            )
        )
        return zone

    def _sync(self, desired):
        plan = self.provider.plan(desired)
        if plan:
            self.provider.apply(plan)
        return plan

    def _query(self, name, rdtype):
        query = make_query(name, rdtype, want_dnssec=True)
        return udp(query, HOST, port=self.dns_port, timeout=5)

    def _served_key_tags(self):
        response = self._query(ZONE_NAME, DNSKEY)
        for rrset in response.answer:
            if rrset.rdtype == DNSKEY:
                return sorted(key_id(rdata) for rdata in rrset)
        return []

    def _signed_answer(self, name):
        response = self._query(name, 'A')
        return any(rrset.rdtype == RRSIG for rrset in response.answer)

    def test_lifecycle(self):
        provider = self.provider
        lookup = Zone(ZONE_NAME, [])

        # enabling on a zone that doesn't exist creates it, writes records,
        # then signs it
        plan = self._sync(self._desired(True))
        self.assertEqual(
            {'dnssec': {'enabled': {'existing': False, 'desired': True}}},
            plan.meta,
        )
        self.assertEqual(1, len(plan.changes))
        self.assertTrue(provider._dnssec_enabled(lookup))
        self.assertTrue(self._signed_answer(f'www.{ZONE_NAME}'))

        keys = provider.dnssec_keys(lookup)
        self.assertEqual(1, len(keys))
        key = keys[0]
        # PowerDNS's defaults: a single ECDSAP256SHA256 combined signing key
        self.assertEqual('csk', key['key_type'])
        self.assertEqual(257, key['flags'])
        self.assertEqual(3, key['protocol'])
        self.assertEqual(13, key['algorithm'])
        self.assertTrue(key['active'])
        self.assertTrue(key['published'])
        self.assertEqual([key['key_tag']], self._served_key_tags())
        # every DS points at the key, at least SHA-256 is present
        self.assertTrue(key['ds'])
        self.assertEqual({key['key_tag']}, {ds.key_tag for ds in key['ds']})
        self.assertEqual({13}, {ds.algorithm for ds in key['ds']})
        self.assertIn(2, {ds.digest_type for ds in key['ds']})

        # nothing to do the second time around
        self.assertIsNone(provider.plan(self._desired(True)))

        # a record change on a signed zone is signed
        desired = self._desired(True)
        desired.add_record(
            Record.new(
                desired, 'mail', {'type': 'A', 'ttl': 60, 'value': '192.0.2.2'}
            )
        )
        plan = self._sync(desired)
        self.assertIsNone(plan.meta)
        self.assertTrue(self._signed_answer(f'mail.{ZONE_NAME}'))

        # a zone signing key's tag matches what's served
        provider._post(
            f'zones/{ZONE_NAME}/cryptokeys',
            # default-zsk-algorithm is empty by default, so it has to be given
            data={
                'keytype': 'zsk',
                'active': True,
                'algorithm': 'ECDSAP256SHA256',
            },
        )
        keys = provider.dnssec_keys(lookup)
        # PowerDNS derives keytype, the combined key is reported as a KSK once
        # there's a separate ZSK
        self.assertEqual(['ksk', 'zsk'], [k['key_type'] for k in keys])
        self.assertEqual([], keys[1]['ds'])
        self.assertEqual(
            sorted(k['key_tag'] for k in keys), self._served_key_tags()
        )

        # a signing only change, disabling, has no record changes
        disable = self._desired(False)
        disable.add_record(
            Record.new(
                disable, 'mail', {'type': 'A', 'ttl': 60, 'value': '192.0.2.2'}
            )
        )
        plan = self._sync(disable)
        self.assertEqual(
            {'dnssec': {'enabled': {'existing': True, 'desired': False}}},
            plan.meta,
        )
        self.assertEqual([], plan.changes)
        self.assertFalse(provider._dnssec_enabled(lookup))
        # disabling deletes the keys
        self.assertEqual([], provider.dnssec_keys(lookup))
        self.assertEqual([], self._served_key_tags())
        self.assertFalse(self._signed_answer(f'www.{ZONE_NAME}'))

        # enabling again generates a new key, the old DS is no good
        enable = self._desired(True)
        enable.add_record(
            Record.new(
                enable, 'mail', {'type': 'A', 'ttl': 60, 'value': '192.0.2.2'}
            )
        )
        plan = self._sync(enable)
        self.assertEqual([], plan.changes)
        keys = provider.dnssec_keys(lookup)
        self.assertEqual(1, len(keys))
        self.assertNotEqual(key['key_tag'], keys[0]['key_tag'])

    def test_unconfigured_leaves_signing_alone(self):
        provider = self.provider
        self._sync(self._desired(True))
        self.assertTrue(provider._dnssec_enabled(Zone(ZONE_NAME, [])))

        # no dnssec config means no opinion
        desired = Zone(ZONE_NAME, [])
        desired.add_record(
            Record.new(
                desired, 'www', {'type': 'A', 'ttl': 60, 'value': '192.0.2.1'}
            )
        )
        self.assertIsNone(provider.plan(desired))
        self.assertTrue(provider._dnssec_enabled(Zone(ZONE_NAME, [])))

    def test_missing_zone(self):
        lookup = Zone(ZONE_NAME, [])
        self.assertFalse(self.provider._dnssec_enabled(lookup))
        self.assertEqual([], self.provider.dnssec_keys(lookup))
