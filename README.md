## PowerDNS API provider for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) provider that targets [PowerDNS's API](https://doc.powerdns.com/authoritative/http-api/index.html).

### Installation

#### Command line

```
pip install octodns-powerdns
```

#### requirements.txt/setup.py

Pinning specific versions or SHAs is recommended to avoid unplanned upgrades.

##### Versions

```
# Start with the latest versions and don't just copy what's here
octodns==0.9.21
octodns-powerdns==0.0.3
requests==2.31.0
```

##### SHAs

```
# Start with the latest/specific versions and don't just copy what's here
-e git+https://git@github.com/octodns/octodns.git@67ea0b0ea7961e37b028cfe21c463fa3e5090c8f#egg=octodns
-e git+https://git@github.com/octodns/octodns-powerdns.git@e33349e5edfe4e12a1d179a32a5f70a8ec4c2aad#egg=octodns_powerdns
requests==2.31.0
```

### Configuration

```yaml
providers:
  powerdns:
      class: octodns_powerdns.PowerDnsProvider
      # The host on which PowerDNS api is listening (required)
      host: fqdn
      # The port on which PowerDNS api is listening (optional, default 8081)
      port: 8081
      # The api key that grants access (required, example is using an env var)
      api_key: env/POWERDNS_API_KEY
      # The URL scheme (optional, default http)
      # scheme: https
      # Check SSL certificate (optional, default True)
      # ssl_verify: true
      # Send DNS NOTIFY to secondary servers after change (optional, default false)
      # notify: false
      # The PowerDNS server id used in API URLs (optional, default localhost)
      # server_id: localhost
      # Force dynamic record support on/off, bypassing the runtime probe
      # (optional, default None — probe /config to decide)
      # enable_dynamic: true
```

### Support Information

#### Records

All octoDNS record types are supported.

#### Root NS Records

PowerDnsProvider supports full root NS record management.

#### Dynamic

> [!WARNING]
> **Upgrade Note**: Prior to this release, dynamic records were not supported by this provider and were treated as standard/static records. Upgrading will cause any existing dynamic records in your zone configurations to be created as PowerDNS `LUA` records. If your server is not fully configured for LUA and GeoIP routing, or if you want to maintain the previous behavior, you must set `enable_dynamic: false` in your provider configuration.

PowerDnsProvider supports dynamic A, AAAA, and CNAME records by generating
[PowerDNS LUA records](https://doc.powerdns.com/authoritative/lua-records/index.html)
that route answers via the `continent()`, `country()`, and `region()` geo
helpers backed by the
[geoipbackend](https://doc.powerdns.com/authoritative/backends/geoip.html),
and via the `netmask({...})` helper for subnet/CIDR-based routing.
Pool values are emitted as `pickwhashed({{weight, value}, ...})`; pool
fallback chains are flattened into the selected pool's value list at encode
time.

Subnet/CIDR-based rules are emitted using PowerDNS's `netmask({...})` helper,
which matches the client IP against the listed CIDRs and does **not** require
the geoip backend. A rule may combine subnets and geos; the client matches if
it falls in any listed subnet **or** matches any listed geo. As required by
octoDNS, subnet-based rules take precedence over geo-only rules — ensured
naturally by the `if/elseif` chain ordering.

The full octoDNS dynamic payload (pools, rules, weights, fallback, subnets) is
embedded in a leading Lua comment as a base64-encoded JSON blob so that
`populate` after an `apply` round-trips cleanly — octodns-powerdns parses
that marker rather than trying to read back the generated Lua.

##### Out of scope

- Per-value pool status (`SUPPORTS_POOL_VALUE_STATUS=False`) — all values are
  treated as `obey`.
- Manually-authored LUA records (`PowerDnsProvider/LUA`) — still supported
  via the existing opaque path; they are never reinterpreted as dynamic.

##### Server requirements

For dynamic records to actually resolve correctly, the PowerDNS server must
have `enable-lua-records=yes` (or `shared`). Geo-based routing additionally
requires:

1. The `geoipbackend` loaded via `launch=...,geoip` **and** a MaxMind database
   configured via `geoip-database-files=...`

Subnet/CIDR-based routing uses `netmask()` which is a built-in Lua function
and works with just `enable-lua-records` — no geoip backend is needed.

**Silent-failure warning:** if `enable-lua-records` is on but the geoip
backend is not loaded, PowerDNS will happily serve the generated Lua but
every `continent()`/`country()` call will return an empty string — every
request falls through to the catchall pool. octodns-powerdns probes
`GET /api/v1/servers/{server_id}/config` once per run to check both settings
and disables dynamic support (logging a warning) if either is missing.

> [!NOTE]
> The probe currently gates **all** dynamic support (including subnet-only
> records) on the geoip backend being configured. If you are using only
> subnet-based routing and do not have geoip configured, set
> `enable_dynamic: true` on the provider to force dynamic support on.

If the probe can't run (for example, the API key lacks access to `config`),
set `enable_dynamic: true` on the provider to force dynamic support on. Set
`enable_dynamic: false` to force it off regardless of server configuration.

#### DNSSEC

The provider can turn DNSSEC signing on and off with octoDNS's zone-level
`dnssec` configuration. This depends on DNSSEC support in octoDNS core that
hasn't been released yet.

```yaml
zones:
  example.com.:
    sources:
      - config
    targets:
      - powerdns
    dnssec:
      enabled: true
```

Enabling sets the zone's `dnssec` flag through the API. PowerDNS generates the
keys using its `default-ksk-algorithm` and `default-zsk-algorithm` settings.
With PowerDNS's defaults, that's a single ECDSAP256SHA256 (algorithm 13)
combined signing key. After enabling, octoDNS logs a pointer to
`octodns-dnssec --output-format records`, which prints the DS records for the
parent. Add the DS at the parent once this provider is serving the zone's
delegation. `octodns-dnssec`, or octoDNS's `dnssec_keys(zone)` method, reports
the keys and their DS records at any time. No keys are reported for a zone
that isn't signing, even if PowerDNS still holds inactive keys for it.

PowerDNS's key flags map onto octoDNS's key states:

| PowerDNS `active` | PowerDNS `published` | octoDNS state |
|---|---|---|
| true | true | `active` |
| false | true | `retired` |
| true or false | false | `unpublished` |

PowerDNS doesn't record whether an inactive, published key is waiting to be
used or left over from a rollover, so both are reported as `retired`.
PowerDNS before 4.3 has no `published` flag, and every key was published then.
`octodns-dnssec` marks the DS records of `retired` and `unpublished` keys as
not to be published. PowerDNS's own DS records are passed along, and octoDNS
checks them against the ones it computes.

> [!WARNING]
> Disabling signing deletes all of the zone's keys. Enabling it again
> generates new keys, so the DS records at the parent have to be replaced.

Requirements and behavior:

- The backend that holds the zone has to support DNSSEC. For the generic SQL
  backends, that means setting `gmysql-dnssec=yes` or its equivalent. The
  provider checks the server's configuration when it plans to enable signing,
  treating any value other than `no` or `off` as on, as PowerDNS does.
- PowerDNS rectifies a signed zone after each API change when
  `default-api-rectify` is `yes`, which is the default. If you've turned it
  off, you need to rectify the zone yourself after changes.
- PowerDNS doesn't sign a presigned zone, whose signatures come from its
  primary, so the provider reports it as not signing. `enabled: true` is
  refused for it, or ignored with a warning when `strict_supports` is off.
  `enabled: false` has nothing to do and leaves the zone alone. In PowerDNS,
  disabling would delete the zone's keys and its presigned flag.
- With `notify` on, the provider notifies the secondaries after the record
  changes and again after a signing change, which changes the zone's DNSKEY
  and RRSIG records and, with `soa_edit_api`, its serial.
- Plans show the zone's active and inactive key counts. Inactive keys, e.g.
  left over from a rollover, don't count as signing, and enabling adds a new
  key alongside them without removing them.
- NSEC3 and key algorithms aren't managed by octoDNS. Use PowerDNS's settings
  or API for them.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.

There is a [docker-compose.yml](/docker-compose.yml) file included in the repo that will set up a PowerDNS server with the API enabled for use in development. The api-key for it is `its@secret`.

#### Integration tests

`./script/integration` builds the development PowerDNS image, starts it and a
MariaDB server in containers, and runs the tests in
[tests/integration/](/tests/integration/) against them. It uses `docker` if it
can reach the Docker daemon and `podman` otherwise; set `CONTAINER_RUNTIME` to
choose. The containers are removed when the tests finish. `./script/test` and
`./script/coverage` skip these tests.
