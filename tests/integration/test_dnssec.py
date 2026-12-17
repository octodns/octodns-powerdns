#
# Integration tests for DNSSEC signing against a real PowerDNS server. They're
# skipped unless POWERDNS_INTEGRATION_HOST is set; run them with
# ./script/integration, which starts a server and sets it.
#

from base64 import b64encode
from os import environ
from shlex import split
from subprocess import run
from unittest import TestCase, skipIf, skipUnless

from dns.message import make_query
from dns.query import udp
from dns.rdatatype import DNSKEY, RRSIG
from requests import HTTPError

from octodns.provider import SupportsException
from octodns.provider.base import BaseProvider
from octodns.record import Record
from octodns.zone import Zone

from octodns_powerdns import PowerDnsProvider

HOST = environ.get('POWERDNS_INTEGRATION_HOST')
ZONE_NAME = 'dnssec-integration.test.'


@skipUnless(HOST, 'POWERDNS_INTEGRATION_HOST is not set')
# TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
@skipIf(
    not hasattr(BaseProvider, '_dnssec_state'),
    'octoDNS core without DNSSEC support',
)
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

    def _served_dnskeys(self):
        # core's DnskeyValue, imported here as it only exists in cores with
        # DNSSEC support, and dns.dnssec isn't used, it loads cryptography
        from octodns.record.dnskey import DnskeyValue

        response = self._query(ZONE_NAME, DNSKEY)
        for rrset in response.answer:
            if rrset.rdtype == DNSKEY:
                return [
                    DnskeyValue(
                        {
                            'flags': rdata.flags,
                            'protocol': rdata.protocol,
                            'algorithm': rdata.algorithm,
                            'public_key': b64encode(rdata.key).decode(),
                        }
                    )
                    for rdata in rrset
                ]
        return []

    def _served_key_tags(self):
        return sorted(v.key_tag for v in self._served_dnskeys())

    def assertServedMatchesReported(self, keys):
        # what octodns-dnssec --verify checks: every key that isn't
        # unpublished is served, and every served key is reported
        served = {v.to_rdata_text() for v in self._served_dnskeys()}
        reported = {
            k['dnskey'].to_rdata_text()
            for k in keys
            if k['state'] != 'unpublished'
        }
        self.assertEqual(served, reported)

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
            {
                'enabled': True,
                'operations': ['enable'],
                'state': {
                    'signing': False,
                    'ds_withdrawal_requested': False,
                    'parent_ds_seen': None,
                    'in_progress': False,
                    'can_stop_signing': True,
                    'provider_state': None,
                },
            },
            plan.meta['dnssec'],
        )
        self.assertEqual(1, len(plan.changes))
        self.assertEqual(
            {
                'signing': True,
                'provider_state': 'dnssec=true, presigned=false, '
                'active_keys=1, inactive_keys=0',
            },
            provider._dnssec_state(lookup),
        )
        self.assertTrue(self._signed_answer(f'www.{ZONE_NAME}'))

        keys = provider.dnssec_keys(lookup)
        self.assertEqual(1, len(keys))
        key = keys[0]
        # PowerDNS's defaults: a single ECDSAP256SHA256 combined signing key
        self.assertEqual('csk', key['role'])
        self.assertEqual('active', key['state'])
        self.assertEqual(257, key['dnskey'].flags)
        self.assertEqual(3, key['dnskey'].protocol)
        self.assertEqual(13, key['dnskey'].algorithm)
        self.assertEqual([key['key_tag']], self._served_key_tags())
        # core computes a SHA-256 DS, it matches the one PowerDNS computes
        self.assertEqual(1, len(key['ds']))
        ds = key['ds'][0]
        self.assertEqual(
            (key['key_tag'], 13, 2), (ds.key_tag, ds.algorithm, ds.digest_type)
        )
        self.assertIn(ds.to_rdata_text(), self._powerdns_ds())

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
        self.assertEqual(['ksk', 'zsk'], [k['role'] for k in keys])
        self.assertEqual([], keys[1]['ds'])
        self.assertEqual(
            sorted(k['key_tag'] for k in keys), self._served_key_tags()
        )
        self.assertServedMatchesReported(keys)

        # a signing only change, disabling, has no record changes
        disable = self._desired(False)
        disable.add_record(
            Record.new(
                disable, 'mail', {'type': 'A', 'ttl': 60, 'value': '192.0.2.2'}
            )
        )
        plan = self._sync(disable)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])
        self.assertTrue(plan.meta['dnssec']['state']['signing'])
        self.assertEqual([], plan.changes)
        self.assertFalse(provider._dnssec_state(lookup)['signing'])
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
        self.assertTrue(provider._dnssec_state(Zone(ZONE_NAME, []))['signing'])

        # no dnssec config means no opinion
        desired = Zone(ZONE_NAME, [])
        desired.add_record(
            Record.new(
                desired, 'www', {'type': 'A', 'ttl': 60, 'value': '192.0.2.1'}
            )
        )
        self.assertIsNone(provider.plan(desired))
        self.assertTrue(provider._dnssec_state(Zone(ZONE_NAME, []))['signing'])

    def test_missing_zone(self):
        lookup = Zone(ZONE_NAME, [])
        self.assertEqual(
            {'signing': False}, self.provider._dnssec_state(lookup)
        )
        self.assertEqual([], self.provider.dnssec_keys(lookup))

    def test_leftover_inactive_key(self):
        provider = self.provider
        lookup = Zone(ZONE_NAME, [])
        self._sync(self._desired(True))
        old = provider.dnssec_keys(lookup)[0]

        # deactivating the only key makes PowerDNS report the zone unsigned,
        # but the key stays
        provider._put(
            f'zones/{ZONE_NAME}/cryptokeys/{self._key_id(old)}',
            data={'active': False},
        )
        state = provider._dnssec_state(lookup)
        self.assertFalse(state['signing'])
        self.assertEqual(
            'dnssec=false, presigned=false, active_keys=0, inactive_keys=1',
            state['provider_state'],
        )

        # enabling adds a new active key alongside the inactive one
        plan = self._sync(self._desired(True))
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
        keys = provider.dnssec_keys(lookup)
        # an inactive key that's still published can't be told apart from
        # one pre-published for a rollover, so it's retired
        self.assertEqual(
            ['active', 'retired'], sorted(k['state'] for k in keys)
        )
        self.assertIn(old['key_tag'], [k['key_tag'] for k in keys])
        self.assertEqual(
            'dnssec=true, presigned=false, active_keys=1, inactive_keys=1',
            provider._dnssec_state(lookup)['provider_state'],
        )
        # the retired key is still served
        self.assertServedMatchesReported(keys)

        # once it's unpublished it isn't served
        provider._put(
            f'zones/{ZONE_NAME}/cryptokeys/{self._key_id(old)}',
            data={'active': False, 'published': False},
        )
        keys = provider.dnssec_keys(lookup)
        self.assertEqual(
            ['active', 'unpublished'], sorted(k['state'] for k in keys)
        )
        # the packet cache would serve the old DNSKEY set for a while
        provider._put(f'cache/flush?domain={ZONE_NAME}')
        self.assertNotIn(old['key_tag'], self._served_key_tags())
        self.assertServedMatchesReported(keys)

    def _powerdns_ds(self):
        resp = self.provider._get(f'zones/{ZONE_NAME}/cryptokeys')
        return [
            ds for cryptokey in resp.json() for ds in cryptokey.get('ds', [])
        ]

    def _key_id(self, key):
        # dnssec_keys doesn't expose PowerDNS's key ids, find it by DNSKEY
        resp = self.provider._get(f'zones/{ZONE_NAME}/cryptokeys')
        for cryptokey in resp.json():
            if cryptokey['dnskey'].endswith(key['dnskey'].public_key):
                return cryptokey['id']

    def test_presigned(self):
        provider = self.provider
        lookup = Zone(ZONE_NAME, [])
        # signed first, so the presigned zone still holds PowerDNS keys
        self._sync(self._desired(True))
        # the API refuses to write PRESIGNED metadata, use pdnsutil
        pdnsutil = environ.get('POWERDNS_INTEGRATION_PDNSUTIL')
        if not pdnsutil:
            self.skipTest('POWERDNS_INTEGRATION_PDNSUTIL is not set')
        run(split(pdnsutil) + ['set-presigned', ZONE_NAME], check=True)

        # PowerDNS serves the primary's signatures, it isn't signing
        state = provider._dnssec_state(lookup)
        self.assertEqual(['provider_state', 'signing'], sorted(state))
        self.assertFalse(state['signing'])
        self.assertIn('dnssec=true, presigned=true', state['provider_state'])
        self.assertEqual([], provider.dnssec_keys(lookup))

        # enabling is refused
        with self.assertRaises(SupportsException):
            provider.plan(self._desired(True))
        provider.strict_supports = False
        self.assertIsNone(provider.plan(self._desired(True)))
        # disabling has nothing to do, so the keys and presigned flag stay
        self.assertIsNone(provider.plan(self._desired(False)))
        self.assertTrue(provider._is_presigned(ZONE_NAME))
        self.assertTrue(provider._get(f'zones/{ZONE_NAME}/cryptokeys').json())
