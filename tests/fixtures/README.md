# Test fixtures

Each file is the `udapi` configuration a UniFi controller sends to a gateway, as `{"udapi": {...}}`.

| File | Controller | Used by |
| --- | --- | --- |
| `network-10.6.111.json` | UniFi Network 10.6.111 (Gateway Lite, no VPN) | most tests (`Base`) |
| `network-11.1.69.json` | UniFi Network 11.1.69, read from a UniFi Cloud Gateway Fiber | `RecentController` |

11.1.69 only adds to 10.6.111 (a test checks that no section was removed). It brings: WireGuard servers and clients,
policy routing with trigger tags, the `unicast`/`nexthops` route format, `ALL_*` lists, IDS/IPS, country
filtering, WAN failover, IPsec and Teleport entries, and WAN-side DHCP options, CoS and MAC override.

## Adding a fixture for another controller version

Never commit a raw export: it holds keys, certificates, addresses and names. Anonymise first:

- every value under a key that looks like a secret (`key`, `secret`, `psk`, `pass`, `cert`/`crt`, `token`, `auth`,
  `private`, `serial`, `uuid`, `mac`, user names) becomes `REDACTED`, except WireGuard keys, which must stay valid
  (44 characters of base64 ending in `=`) or the VPN is ignored: use made-up ones, unrelated to the real keys;
- IPv4 addresses move to `10.x.y.z` (private) or `203.0.113.x` (public), IPv6 to `2001:db8::`, MAC addresses to
  `02:00:00:00:00:01`, keeping one-to-one consistency so rules and sets still match;
- host names, domains, descriptions and the names of people or devices are replaced, and so are the same values
  inside derived names (a network name can embed its subnet);
- identifiers (UUIDs) are replaced one-to-one.

`RecentController.test_fixture_is_anonymised` fails if a real-looking address, a MAC address or an unmasked secret
is left. Read the result yourself before committing: it is published.
