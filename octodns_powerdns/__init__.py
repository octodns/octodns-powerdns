#
#
#

import logging
from operator import itemgetter
from urllib.parse import quote_plus

from requests import HTTPError, Session

from octodns import __VERSION__ as octodns_version
from octodns.provider import ProviderException
from octodns.provider.base import BaseProvider
from octodns.record import Record

try:  # pragma: no cover
    from octodns.record.https import HttpsValue
    from octodns.record.svcb import SvcbValue

    SUPPORTS_SVCB = True
except ImportError:  # pragma: no cover
    SUPPORTS_SVCB = False

try:  # pragma: no cover
    from octodns.record.uri import UriValue

    SUPPORTS_URI = True
except ImportError:  # pragma: no cover
    SUPPORTS_URI = False


from .dynamic import decode as _dynamic_decode
from .dynamic import encode as _dynamic_encode
from .record import PowerDnsLuaRecord

# TODO: remove __VERSION__ with the next major version release
__version__ = __VERSION__ = '1.2.0'


def _encode_zone_name(name):
    # Powerdns uses a special encoding for URLs. Instead of "%2F" for a slash,
    # the slash must be encoded with "=2F". (This must be done in version 4.7.3
    # from Debian, from version >= 4.8 Powerdns accepts “%2F” and “=2F” as path
    # argument. The output of "/api/v1/servers/localhost/zones" still shows the
    # zone URL with "=2F")
    return quote_plus(name).replace('%', '=')


# Launch backends that can hold DNSSEC keys and the setting that has to be set
# for them to do so. A backend that isn't listed here is assumed to be capable,
# so the check can only refuse configurations it understands.
_DNSSEC_BACKEND_SETTINGS = {
    'bind': 'dnssec-db',
    'geoip': 'dnssec-keydir',
    'gmysql': 'dnssec',
    'godbc': 'dnssec',
    'gpgsql': 'dnssec',
    'gsqlite3': 'dnssec',
}


def _escape_unescaped_semicolons(value):
    pieces = value.split(';')
    if len(pieces) == 1:
        return value
    last = pieces.pop()
    joined = ';'.join([p if p and p[-1] == '\\' else f'{p}\\' for p in pieces])
    ret = f'{joined};{last}'
    return ret


class PowerDnsBaseProvider(BaseProvider):
    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC_SUBNETS = True
    SUPPORTS_POOL_VALUE_STATUS = False
    SUPPORTS_ROOT_NS = True
    SUPPORTS_MULTIVALUE_PTR = True
    SUPPORTS_DNSSEC = True
    # Operation names, the values of core's DnssecOperation, spelled out so
    # that applying a plan doesn't depend on a core version that has it.
    # DnssecOperation is a str enum, so its members compare equal to these.
    DNSSEC_OPERATION_ENABLE = 'enable'
    DNSSEC_OPERATION_STOP_SIGNING = 'stop_signing'
    SUPPORTS = set(
        (
            'A',
            'AAAA',
            'ALIAS',
            'CAA',
            'CNAME',
            'DS',
            'LOC',
            'MX',
            'NAPTR',
            'NS',
            'PTR',
            'SSHFP',
            'SRV',
            'TLSA',
            'TXT',
            PowerDnsLuaRecord._type,
        )
    )
    # These are only supported if we have a new enough octoDNS core
    if SUPPORTS_SVCB:  # pragma: no cover
        SUPPORTS.add('HTTPS')
        SUPPORTS.add('SVCB')

    if SUPPORTS_URI:  # pragma: no cover
        SUPPORTS.add('URI')

    TIMEOUT = 5

    POWERDNS_MODES_OF_OPERATION = {
        'native',
        'primary',
        'secondary',
        'master',
        'slave',
    }
    POWERDNS_LEGACY_MODES_OF_OPERATION = {'native', 'master', 'slave'}

    def __init__(
        self,
        id,
        host,
        api_key,
        port=8081,
        scheme="http",
        ssl_verify=True,
        timeout=TIMEOUT,
        soa_edit_api='default',
        mode_of_operation='master',
        notify=False,
        server_id='localhost',
        enable_dynamic=None,
        *args,
        **kwargs,
    ):
        super().__init__(id, *args, **kwargs)

        if getattr(self, '_get_nameserver_record', False):
            raise ProviderException(
                '_get_nameserver_record no longer '
                'supported; instead migrate to using a '
                'dynamic source for zones; see '
                'CHANGELOG.md'
            )

        self.host = host
        self.port = int(port)
        self.scheme = scheme
        self.timeout = timeout
        self.notify = notify
        self.server_id = server_id

        self._powerdns_version = None
        self._supports_dynamic = enable_dynamic
        self._dnssec_capable = None

        sess = Session()
        sess.headers.update(
            {
                'X-API-Key': api_key,
                'User-Agent': f'octodns/{octodns_version} octodns-powerdns/{__VERSION__}',
            }
        )
        sess.verify = ssl_verify
        self._sess = sess

        self.soa_edit_api = soa_edit_api
        # to avoid making an API call to get the pdns version during the
        # constructor we'll check the value against the larger set of possible
        # values. the first time we do something that requires the mode of
        # operation we'll do the work of fully vetting it based on version
        if mode_of_operation not in self.POWERDNS_MODES_OF_OPERATION:
            raise ValueError(
                f'invalid mode_of_operation "{mode_of_operation}" - available values: {self.POWERDNS_MODES_OF_OPERATION}'
            )
        # start out with an unset valid
        self._mode_of_operation = None
        # store what we were passed so that we can check it when the time comes
        self._mode_of_operation_arg = mode_of_operation

    def _request(self, method, path, data=None):
        self.log.debug('_request: method=%s, path=%s', method, path)

        url = (
            f'{self.scheme}://{self.host}:{self.port:d}/api/v1/servers/'
            f'{self.server_id}/{path}'.rstrip('/')
        )
        # Strip trailing / from url.
        resp = self._sess.request(method, url, json=data, timeout=self.timeout)
        self.log.debug('_request:   status=%d', resp.status_code)
        resp.raise_for_status()
        return resp

    def _get(self, path, data=None):
        return self._request('GET', path, data=data)

    def _post(self, path, data=None):
        return self._request('POST', path, data=data)

    def _put(self, path, data=None):
        return self._request('PUT', path, data=data)

    def _patch(self, path, data=None):
        return self._request('PATCH', path, data=data)

    def _data_for_multiple(self, rrset):
        # TODO: geo not supported
        return {
            'type': rrset['type'],
            'values': [r['content'] for r in rrset['records']],
            'ttl': rrset['ttl'],
        }

    _data_for_A = _data_for_multiple
    _data_for_AAAA = _data_for_multiple
    _data_for_NS = _data_for_multiple
    _data_for_PTR = _data_for_multiple

    def _data_for_TLSA(self, rrset):
        values = []
        for record in rrset['records']:
            (
                certificate_usage,
                selector,
                matching_type,
                certificate_association_data,
            ) = record['content'].split(' ', 3)
            values.append(
                {
                    'certificate_usage': certificate_usage,
                    'selector': selector,
                    'matching_type': matching_type,
                    'certificate_association_data': certificate_association_data,
                }
            )
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_DS(self, rrset):
        values = []
        for record in rrset['records']:
            key_tag, algorithm, digest_type, digest = record['content'].split(
                ' ', 3
            )
            value = {
                'key_tag': key_tag,
                'algorithm': algorithm,
                'digest_type': digest_type,
                'digest': digest,
            }
            values.append(value)

        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_CAA(self, rrset):
        values = []
        for record in rrset['records']:
            flags, tag, value = record['content'].split(' ', 2)
            values.append({'flags': flags, 'tag': tag, 'value': value[1:-1]})
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_single(self, rrset):
        return {
            'type': rrset['type'],
            'value': rrset['records'][0]['content'],
            'ttl': rrset['ttl'],
        }

    _data_for_ALIAS = _data_for_single
    _data_for_CNAME = _data_for_single

    def _data_for_quoted(self, rrset):
        return {
            'type': rrset['type'],
            'values': [
                _escape_unescaped_semicolons(r['content'][1:-1])
                for r in rrset['records']
            ],
            'ttl': rrset['ttl'],
        }

    _data_for_TXT = _data_for_quoted

    def _data_for_LOC(self, rrset):
        values = []
        for record in rrset['records']:
            (
                lat_degrees,
                lat_minutes,
                lat_seconds,
                lat_direction,
                long_degrees,
                long_minutes,
                long_seconds,
                long_direction,
                altitude,
                size,
                precision_horz,
                precision_vert,
            ) = (record['content'].replace('m', '').split(' ', 11))
            values.append(
                {
                    'lat_degrees': int(lat_degrees),
                    'lat_minutes': int(lat_minutes),
                    'lat_seconds': float(lat_seconds),
                    'lat_direction': lat_direction,
                    'long_degrees': int(long_degrees),
                    'long_minutes': int(long_minutes),
                    'long_seconds': float(long_seconds),
                    'long_direction': long_direction,
                    'altitude': float(altitude),
                    'size': float(size),
                    'precision_horz': float(precision_horz),
                    'precision_vert': float(precision_vert),
                }
            )
        return {'ttl': rrset['ttl'], 'type': rrset['type'], 'values': values}

    def _data_for_MX(self, rrset):
        values = []
        for record in rrset['records']:
            preference, exchange = record['content'].split(' ', 1)
            values.append({'preference': preference, 'exchange': exchange})
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_NAPTR(self, rrset):
        values = []
        for record in rrset['records']:
            order, preference, flags, service, regexp, replacement = record[
                'content'
            ].split(' ', 5)
            values.append(
                {
                    'order': order,
                    'preference': preference,
                    'flags': flags[1:-1],
                    'service': service[1:-1],
                    'regexp': regexp[1:-1],
                    'replacement': replacement,
                }
            )
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_SSHFP(self, rrset):
        values = []
        for record in rrset['records']:
            algorithm, fingerprint_type, fingerprint = record['content'].split(
                ' ', 2
            )
            values.append(
                {
                    'algorithm': algorithm,
                    'fingerprint_type': fingerprint_type,
                    'fingerprint': fingerprint,
                }
            )
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_SRV(self, rrset):
        values = []
        for record in rrset['records']:
            priority, weight, port, target = record['content'].split(' ', 3)
            values.append(
                {
                    'priority': priority,
                    'weight': weight,
                    'port': port,
                    'target': target,
                }
            )
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_HTTPS(self, rrset):
        values = []
        for record in rrset['records']:
            value = HttpsValue.parse_rdata_text(record['content'])
            values.append(value)
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_SVCB(self, rrset):
        values = []
        for record in rrset['records']:
            value = SvcbValue.parse_rdata_text(record['content'])
            values.append(value)
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    def _data_for_LUA(self, rrset):
        records = rrset['records']
        # A dynamic record always serializes to exactly one content entry; if
        # the rrset has one record matching a dynamic-capable qtype, try to
        # decode the octodns-dynamic marker.
        if len(records) == 1:
            _type, script = records[0]['content'].split(' ', 1)
            if (
                _type in ('A', 'AAAA', 'CNAME')
                and script.startswith('"')
                and script.endswith('"')
            ):
                try:
                    data = _dynamic_decode(script[1:-1], _type)
                except ValueError:
                    pass
                else:
                    data['ttl'] = rrset['ttl']
                    return data
        values = []
        for record in records:
            _type, script = record['content'].split(' ', 1)
            values.append({'type': _type, 'script': script[1:-1]})
        return {
            'ttl': rrset['ttl'],
            'type': PowerDnsLuaRecord._type,
            'values': values,
        }

    def _data_for_URI(self, rrset):
        values = []
        for record in rrset['records']:
            value = UriValue.parse_rdata_text(record['content'])
            values.append(value)
        return {'type': rrset['type'], 'values': values, 'ttl': rrset['ttl']}

    @property
    def powerdns_version(self):
        if self._powerdns_version is None:
            try:
                resp = self._get('')
            except HTTPError as e:
                if e.response.status_code == 401:
                    # Nicer error message for auth problems
                    raise Exception(f'PowerDNS unauthorized host={self.host}')
                raise

            version = resp.json()['version']
            self.log.debug(
                'powerdns_version: got version %s from server', version
            )
            # The extra `-` split is to handle pre-release and source built
            # versions like 4.5.0-alpha0.435.master.gcb114252b
            self._powerdns_version = [
                int(p.split('-')[0]) for p in version.split('.')[:3]
            ]

        return self._powerdns_version

    @property
    def SUPPORTS_DYNAMIC(self):
        if self._supports_dynamic is None:
            self._supports_dynamic = self._probe_dynamic_support()
        return self._supports_dynamic

    def _probe_dynamic_support(self):
        try:
            resp = self._get('config')
            config = {item['name']: item['value'] for item in resp.json()}
        except (HTTPError, TypeError, KeyError, ValueError) as e:
            self.log.warning(
                'SUPPORTS_DYNAMIC: probe failed (%s), dynamic records '
                'disabled; set enable_dynamic=true to force',
                e,
            )
            return False
        lua_mode = config.get('enable-lua-records', '')
        if lua_mode not in ('yes', 'shared'):
            self.log.warning(
                'SUPPORTS_DYNAMIC: enable-lua-records=%r, dynamic records '
                'disabled; set enable_dynamic=true to force',
                lua_mode,
            )
            return False
        launch = [p.strip() for p in config.get('launch', '').split(',')]
        has_geoip = 'geoip' in launch or bool(
            config.get('geoip-database-files', '')
        )
        if not has_geoip:
            self.log.warning(
                'SUPPORTS_DYNAMIC: geoip backend not configured, dynamic '
                'records disabled; set enable_dynamic=true to force'
            )
            return False
        return True

    @property
    def soa_edit_api(self):
        # >>> [4, 4, 3] >= [4, 3]
        # True
        # >>> [4, 3, 3] >= [4, 3]
        # True
        # >>> [4, 1, 3] >= [4, 3]
        # False
        return self._soa_edit_api

    @soa_edit_api.setter
    def soa_edit_api(self, value):
        settings = {
            'default',
            'increase',
            'epoch',
            'soa-edit',
            'soa-edit-increase',
        }

        if value in settings:
            self._soa_edit_api = value
        else:
            raise ValueError(
                f'invalid soa_edit_api, "{value}" - available values: {settings}'
            )

    @property
    def mode_of_operation(self):
        if self._mode_of_operation is None:
            # start with what we were passed as a provider arg
            value = self._mode_of_operation_arg
            # we previously validated things against
            # POWERDNS_MODES_OF_OPERATION, the newer/larger set. If we're
            # running an (much) older version we need to check against the
            # reduced set of options now that we can get the version
            if (
                self.powerdns_version < [4, 5]
                and value not in self.POWERDNS_LEGACY_MODES_OF_OPERATION
            ):
                raise ValueError(
                    f'invalid mode_of_operation "{value}" - available values: {self.POWERDNS_LEGACY_MODES_OF_OPERATION}'
                )
            # we have a value we can now confidentily use
            self._mode_of_operation = value

        return self._mode_of_operation

    @property
    def check_status_not_found(self):
        # >=4.2.x returns 404 when not found
        return self.powerdns_version >= [4, 2]

    def list_zones(self):
        self.log.debug('list_zones:')
        resp = self._get('zones')
        return sorted([z['name'] for z in resp.json()])

    def populate(self, zone, target=False, lenient=False):
        self.log.debug(
            'populate: name=%s, target=%s, lenient=%s',
            zone.name,
            target,
            lenient,
        )
        encoded_name = _encode_zone_name(zone.name)
        resp = None
        try:
            resp = self._get(f'zones/{encoded_name}')
            self.log.debug('populate:   loaded')
        except HTTPError as e:
            error = self._get_error(e)
            if e.response.status_code == 401:
                # Nicer error message for auth problems
                raise Exception(f'PowerDNS unauthorized host={self.host}')
            elif e.response.status_code == 404 and self.check_status_not_found:
                # 404 means powerdns doesn't know anything about the requested
                # domain. We'll just ignore it here and leave the zone
                # untouched.
                pass
            elif (
                e.response.status_code == 422
                and error.startswith('Could not find domain ')
                and not self.check_status_not_found
            ):
                # 422 means powerdns doesn't know anything about the requested
                # domain. We'll just ignore it here and leave the zone
                # untouched.
                pass
            else:
                # just re-throw
                raise

        before = len(zone.records)
        exists = False

        if resp:
            exists = True
            for rrset in resp.json()['rrsets']:
                _type = rrset['type']
                _provider_specific_type = f'PowerDnsProvider/{_type}'
                if (
                    _type not in self.SUPPORTS
                    and _provider_specific_type not in self.SUPPORTS
                ):
                    continue
                data_for = getattr(self, f'_data_for_{_type}')
                record_name = zone.hostname_from_fqdn(rrset['name'])
                record = Record.new(
                    zone,
                    record_name,
                    data_for(rrset),
                    source=self,
                    lenient=lenient,
                )
                zone.add_record(record, lenient=lenient)

        self.log.info(
            'populate:   found %s records, exists=%s',
            len(zone.records) - before,
            exists,
        )
        return exists

    def _records_for_multiple(self, record):
        return [
            {'content': v, 'disabled': False} for v in record.values
        ], record._type

    def _records_for_dynamic(self, record):
        script = _dynamic_encode(record)
        content = f'{record._type} "{script}"'
        return [{'content': content, 'disabled': False}], 'LUA'

    def _records_for_A(self, record):
        if record.dynamic:
            return self._records_for_dynamic(record)
        return self._records_for_multiple(record)

    _records_for_AAAA = _records_for_A
    _records_for_NS = _records_for_multiple
    _records_for_PTR = _records_for_multiple

    def _records_for_TLSA(self, record):
        return [
            {
                'content': f'{v.certificate_usage} {v.selector} {v.matching_type} {v.certificate_association_data}',
                'disabled': False,
            }
            for v in record.values
        ], record._type

    def _records_for_DS(self, record):
        data = []
        for v in record.values:
            content = f'{v.key_tag} {v.algorithm} {v.digest_type} {v.digest}'
            data.append({'content': content, 'disabled': False})
        return data, record._type

    def _records_for_CAA(self, record):
        return [
            {'content': f'{v.flags} {v.tag} "{v.value}"', 'disabled': False}
            for v in record.values
        ], record._type

    def _records_for_single(self, record):
        return [{'content': record.value, 'disabled': False}], record._type

    _records_for_ALIAS = _records_for_single

    def _records_for_CNAME(self, record):
        if record.dynamic:
            return self._records_for_dynamic(record)
        return self._records_for_single(record)

    def _records_for_quoted(self, record):
        return [
            {'content': f'"{v}"', 'disabled': False} for v in record.values
        ], record._type

    _records_for_TXT = _records_for_quoted

    def _records_for_LOC(self, record):
        return [
            {
                'content': '%d %d %0.3f %s %d %d %.3f %s %0.2fm %0.2fm %0.2fm %0.2fm'
                % (
                    int(v.lat_degrees),
                    int(v.lat_minutes),
                    float(v.lat_seconds),
                    v.lat_direction,
                    int(v.long_degrees),
                    int(v.long_minutes),
                    float(v.long_seconds),
                    v.long_direction,
                    float(v.altitude),
                    float(v.size),
                    float(v.precision_horz),
                    float(v.precision_vert),
                ),
                'disabled': False,
            }
            for v in record.values
        ], record._type

    def _records_for_MX(self, record):
        return [
            {'content': f'{v.preference} {v.exchange}', 'disabled': False}
            for v in record.values
        ], record._type

    def _records_for_NAPTR(self, record):
        return [
            {
                'content': f'{v.order} {v.preference} "{v.flags}" "{v.service}" '
                f'"{v.regexp}" {v.replacement}',
                'disabled': False,
            }
            for v in record.values
        ], record._type

    def _records_for_SSHFP(self, record):
        return [
            {
                'content': f'{v.algorithm} {v.fingerprint_type} {v.fingerprint}',
                'disabled': False,
            }
            for v in record.values
        ], record._type

    def _records_for_SRV(self, record):
        return [
            {
                'content': f'{v.priority} {v.weight} {v.port} {v.target}',
                'disabled': False,
            }
            for v in record.values
        ], record._type

    def _records_for_SVCB(self, record):
        return [
            {'content': v.rdata_text, 'disabled': False} for v in record.values
        ], record._type

    _records_for_HTTPS = _records_for_SVCB
    _records_for_URI = _records_for_SVCB

    def _records_for_PowerDnsProvider_LUA(self, record):
        return [
            {'content': f'{v._type} "{v.script}"', 'disabled': False}
            for v in record.values
        ], 'LUA'

    def _records_for(self, record):
        name = f'_records_for_{record._type}'.replace('/', '_')
        return getattr(self, name)(record)

    def _mod_Create(self, change):
        new = change.new
        records, _type = self._records_for(new)
        return {
            'name': new.fqdn,
            'type': _type,
            'ttl': new.ttl,
            'changetype': 'REPLACE',
            'records': records,
        }

    def _mod_Update(self, change):
        new_records, new_type = self._records_for(change.new)
        _, existing_type = self._records_for(change.existing)
        replace = {
            'name': change.new.fqdn,
            'type': new_type,
            'ttl': change.new.ttl,
            'changetype': 'REPLACE',
            'records': new_records,
        }
        # When the backing rrset type changes (e.g. a static A becoming a
        # dynamic A, which is stored as an LUA rrset), the old rrset has to
        # be explicitly deleted — a REPLACE on the new type leaves the old
        # rrset alone.
        if existing_type != new_type:
            return [
                {
                    'name': change.existing.fqdn,
                    'type': existing_type,
                    'changetype': 'DELETE',
                },
                replace,
            ]
        return replace

    def _mod_Delete(self, change):
        existing = change.existing
        records, _type = self._records_for(existing)
        return {
            'name': existing.fqdn,
            'type': _type,
            'ttl': existing.ttl,
            'changetype': 'DELETE',
            'records': records,
        }

    def _get_error(self, http_error):
        try:
            return http_error.response.json()['error']
        except Exception:
            return ''

    def _is_zone_not_found(self, http_error):
        # >=4.2 returns 404 for an unknown zone, older versions 422
        status_code = http_error.response.status_code
        if self.check_status_not_found:
            return status_code == 404
        return status_code == 422 and self._get_error(http_error).startswith(
            'Could not find domain '
        )

    def _apply(self, plan):
        desired = plan.desired
        changes = plan.changes
        encoded_name = _encode_zone_name(desired.name)
        self.log.debug(
            '_apply: zone=%s, len(changes)=%d', desired.name, len(changes)
        )

        mods = []
        for change in changes:
            class_name = change.__class__.__name__
            result = getattr(self, f'_mod_{class_name}')(change)
            if isinstance(result, list):
                mods.extend(result)
            else:
                mods.append(result)

        # Ensure that any DELETE modifications always occur before any REPLACE
        # modifications. This ensures that an A record can be replaced by a
        # CNAME record and vice-versa.
        mods.sort(key=itemgetter('changetype'))

        self.log.debug('_apply:   sending change request')

        try:
            self._patch(f'zones/{encoded_name}', data={'rrsets': mods})
            self.log.debug('_apply:   patched')
        except HTTPError as e:
            error = self._get_error(e)
            if not (
                (e.response.status_code == 404 and self.check_status_not_found)
                or (
                    e.response.status_code == 422
                    and error.startswith('Could not find domain ')
                    and not self.check_status_not_found
                )
            ):
                self.log.error(
                    '_apply:   status=%d, text=%s',
                    e.response.status_code,
                    e.response.text,
                )
                raise

            self.log.info('_apply:   creating zone=%s', desired.name)
            # 404 or 422 means powerdns doesn't know anything about the
            # requested domain. We'll try to create it with the correct
            # records instead of update. Hopefully all the mods are
            # creates :-)
            data = {
                'name': desired.name,
                'kind': self.mode_of_operation,
                'masters': [],
                'nameservers': [],
                'rrsets': mods,
                'soa_edit_api': self.soa_edit_api,
                'serial': 0,
            }
            try:
                self._post('zones', data)
            except HTTPError as e:
                self.log.error(
                    '_apply:   status=%d, text=%s',
                    e.response.status_code,
                    e.response.text,
                )
                raise
            self.log.debug('_apply:   created')

        # dnssec_meta is None unless the desired zone configures
        # dnssec.enabled and core planned operations for it. It doesn't exist
        # in octoDNS releases without DNSSEC support, which never plan any.
        dnssec_meta = getattr(plan, 'dnssec_meta', None)
        operations = dnssec_meta['dnssec']['operations'] if dnssec_meta else []

        # notify for the record changes before the DNSSEC operations, so that
        # a failed operation doesn't keep them from the secondaries
        if self.notify and (changes or not operations):
            self._request_notify(encoded_name)

        # DNSSEC operations come after records are written so that a zone
        # that doesn't exist yet is created first
        for operation in operations:
            self._apply_dnssec_operation(desired, encoded_name, operation)

        if operations:
            # turning signing on or off changes the zone's DNSKEY and RRSIG
            # records and, with soa_edit_api, bumps its serial, so the
            # secondaries need to hear about it too
            if self.notify:
                self._request_notify(encoded_name)
            if self.DNSSEC_OPERATION_ENABLE in operations:
                # best effort, never raises, the apply has already succeeded
                self._dnssec_log_ds(desired)

        self.log.debug('_apply:   complete')

    def _server_config(self):
        resp = self._get('config')
        return {item['name']: item['value'] for item in resp.json()}

    @property
    def dnssec_capable(self):
        '''
        Whether the server's configuration has a backend that can store DNSSEC
        keys. True when it can't tell, so this only catches the common case of
        a generic SQL backend without `<backend>-dnssec=yes`.
        '''
        if self._dnssec_capable is None:
            self._dnssec_capable = self._probe_dnssec_capable()
        return self._dnssec_capable

    def _probe_dnssec_capable(self):
        try:
            config = self._server_config()
        except (HTTPError, TypeError, KeyError, ValueError) as e:
            self.log.warning(
                'dnssec_capable: probe failed (%s), assuming capable', e
            )
            return True
        for backend in config.get('launch', '').split(','):
            backend = backend.strip()
            if not backend:
                continue
            # a named instance, gmysql:other, uses gmysql-other-* settings
            kind = backend.split(':', 1)[0]
            setting = _DNSSEC_BACKEND_SETTINGS.get(kind)
            if setting is None:
                # not one we know how to check, lmdb for example, which is
                # always capable
                return True
            prefix = backend.replace(':', '-')
            if setting == 'dnssec':
                # a boolean, off by default. PowerDNS treats any value other
                # than no or off as on (ArgvMap::mustDo).
                value = config.get(f'{prefix}-{setting}', 'no')
                if value not in ('no', 'off'):
                    return True
            elif config.get(f'{prefix}-{setting}'):
                return True
        return False

    def _is_presigned(self, encoded_name):
        # the zone object doesn't include presigned, at least through 4.9, so
        # read the metadata. PowerDNS treats a value of 1 as presigned.
        try:
            resp = self._get(f'zones/{encoded_name}/metadata/PRESIGNED')
        except HTTPError as e:
            if not self._is_zone_not_found(e):
                raise
            return False
        return '1' in resp.json().get('metadata', [])

    def _process_desired_zone(self, desired):
        desired = super()._process_desired_zone(desired)
        # octoDNS cores without DNSSEC support have no zone dnssec config
        dnssec = getattr(desired, 'dnssec', None) or {}
        if dnssec.get('enabled') is True and self._is_presigned(
            _encode_zone_name(desired.name)
        ):
            # a presigned zone is served with the signatures its primary
            # provided, PowerDNS can't sign it: enabling fails and disabling
            # deletes any keys and the presigned flag. enabled: false is left
            # to core, which plans nothing for a zone that isn't signing.
            self.supports_warn_or_except(
                f'{desired.decoded_name} is presigned, PowerDNS can\'t sign it',
                'ignoring dnssec config',
            )
            desired.dnssec = {}
        return desired

    def _dnssec_state(self, zone):
        # Errors reading the zone or its presigned flag fail the plan, they
        # decide what's planned. The key counts are only for display, so an
        # error reading them is logged and they're reported as unknown.
        self.log.debug('_dnssec_state: zone=%s', zone.decoded_name)
        encoded_name = _encode_zone_name(zone.name)
        try:
            resp = self._get(f'zones/{encoded_name}')
        except HTTPError as e:
            if not self._is_zone_not_found(e):
                raise
            # a zone that doesn't exist yet isn't signed
            return {'signing': False}
        dnssec = resp.json().get('dnssec') is True
        presigned = self._is_presigned(encoded_name)

        # PowerDNS derives dnssec from the zone having at least one active key
        # (or being presigned), so inactive keys left behind, e.g. from a
        # rollover or a manually deactivated key, don't show up in it. Count
        # them so they're visible in the plan.
        try:
            cryptokeys = self._get(f'zones/{encoded_name}/cryptokeys').json()
            active = sum(1 for k in cryptokeys if k.get('active'))
            inactive = len(cryptokeys) - active
        except (HTTPError, ValueError) as e:
            self.log.warning(
                '_dnssec_state: unable to read the DNSSEC keys of %s: %s',
                zone.decoded_name,
                e,
            )
            active = inactive = 'unknown'

        state = {
            # a presigned zone is served with the signatures its primary
            # provided, PowerDNS isn't signing it
            'signing': dnssec and not presigned,
            'provider_state': (
                f'dnssec={str(dnssec).lower()}, '
                f'presigned={str(presigned).lower()}, '
                f'active_keys={active}, inactive_keys={inactive}'
            ),
        }
        self.log.debug('_dnssec_state:   state=%s', state)
        return state

    def _dnssec_operations(self, zone, state, enabled):
        # core's default sequence is right for PowerDNS: there's no DS
        # withdrawal step and signing is all or nothing. The override only
        # adds a check that the server can sign so that a misconfiguration
        # shows up in the plan rather than half way through an apply.
        operations = super()._dnssec_operations(zone, state, enabled)
        if (
            self.DNSSEC_OPERATION_ENABLE in operations
            and not self.dnssec_capable
        ):
            raise ProviderException(
                f'{zone.decoded_name}: unable to enable DNSSEC, the '
                f'PowerDNS server at {self.host} has no DNSSEC-capable '
                'backend configured, e.g. gmysql-dnssec=yes'
            )
        return operations

    def _dnssec_keys(self, zone):
        # The cryptokeys list endpoint never includes private key material.
        # A zone that doesn't exist yet has no keys.
        self.log.debug('_dnssec_keys: zone=%s', zone.decoded_name)
        encoded_name = _encode_zone_name(zone.name)
        try:
            resp = self._get(f'zones/{encoded_name}/cryptokeys')
        except HTTPError as e:
            if not self._is_zone_not_found(e):
                raise
            return []

        cryptokeys = resp.json()
        # a zone without an active key isn't signing, and a presigned one is
        # signed by its primary, PowerDNS's keys aren't used for either
        if not any(k.get('active') is True for k in cryptokeys):
            return []
        if self._is_presigned(encoded_name):
            return []

        keys = []
        for cryptokey in cryptokeys:
            dnskey = cryptokey.get('dnskey')
            if not dnskey:
                # no public key to report
                continue
            key = {'dnskey': dnskey}
            # PowerDNS's own DS records, for keys with the SEP flag, core
            # checks them against the ones it computes from the DNSKEY
            ds = cryptokey.get('ds')
            if ds:
                key['ds'] = ds
            # keytype is derived by PowerDNS: a key with the SEP flag is a csk
            # until the zone also has a zsk, then it's a ksk
            role = cryptokey.get('keytype')
            if role in ('ksk', 'zsk', 'csk'):
                key['role'] = role
            state = self._dnssec_key_state(cryptokey)
            if state is not None:
                key['state'] = state
            keys.append(key)
        return keys

    def _dnssec_key_state(self, cryptokey):
        active = cryptokey.get('active')
        # published was added in 4.3, before that every key was published
        published = cryptokey.get('published', True)
        if published is False:
            # not in the DNSKEY RRset, whether or not it signs, so its DS
            # mustn't be published
            return 'unpublished'
        if published is not True:
            return None
        if active is True:
            return 'active'
        if active is False:
            # an inactive, published key is either pre-published for a
            # rollover or left over from one, PowerDNS doesn't record which,
            # and core's contract calls such a key retired
            return 'retired'
        return None

    def _apply_dnssec_operation(self, desired, encoded_name, operation):
        name = desired.decoded_name
        if operation == self.DNSSEC_OPERATION_ENABLE:
            self.log.info('_apply: enabling DNSSEC for %s', name)
            enabled = True
        elif operation == self.DNSSEC_OPERATION_STOP_SIGNING:
            self.log.warning(
                '_apply: disabling DNSSEC for %s, PowerDNS deletes all of '
                'its keys; enabling it again generates new keys and needs a '
                'new DS at the parent',
                name,
            )
            enabled = False
        else:
            # withdraw_ds isn't planned, SUPPORTS_DNSSEC_DS_WITHDRAWAL is
            # False
            raise ProviderException(
                f'{name}: unsupported DNSSEC operation {operation}'
            )

        try:
            self._put(f'zones/{encoded_name}', data={'dnssec': enabled})
        except HTTPError as e:
            error = self._get_error(e)
            if (
                e.response.status_code == 422
                and 'No backend was able to secure' in error
            ):
                raise ProviderException(
                    f'{name}: unable to enable DNSSEC, the PowerDNS server '
                    f'at {self.host} has no DNSSEC-capable backend '
                    f'configured, e.g. gmysql-dnssec=yes: {error}'
                ) from e
            self.log.error(
                '_apply:   status=%d, text=%s',
                e.response.status_code,
                e.response.text,
            )
            raise

    def _request_notify(self, zoneid):
        self.log.debug('_request_notify: requesting notification: %s', zoneid)
        self._put(f'zones/{zoneid}/notify')


class PowerDnsProvider(PowerDnsBaseProvider):
    def __init__(
        self,
        id,
        host,
        api_key,
        port=8081,
        nameserver_values=None,
        nameserver_ttl=None,
        *args,
        **kwargs,
    ):
        self.log = logging.getLogger(f'PowerDnsProvider[{id}]')
        self.log.debug(
            '__init__: id=%s, host=%s, port=%d, '
            'nameserver_values=%s, nameserver_ttl=%s',
            id,
            host,
            port,
            nameserver_values,
            nameserver_ttl,
        )
        super().__init__(
            id, host=host, api_key=api_key, port=port, *args, **kwargs
        )

        if nameserver_values or nameserver_ttl:
            raise ProviderException(
                'nameserver_values parameter no longer '
                'supported; migrate root NS records to '
                'sources; see CHANGELOG.md'
            )
