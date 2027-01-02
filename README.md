# tuxgate

[Français](README.fr.md)

Turns a Debian/Ubuntu machine into a UniFi-managed gateway: the controller sees it as a Gateway Lite (UXG),
and whatever you configure in UniFi is applied here.

This project is not affiliated with Ubiquiti. The protocol is undocumented: a UniFi update can break it.

## Installation

```bash
sudo apt install ./tuxgate_0.1.0_all.deb
```

The controller, if it has to run on this machine (about 750 MB, downloaded from Ubiquiti, SHA-256 verified):

```bash
sudo tuxgate install-server
```

The package asks which gateway to present: Gateway Lite (one WAN, the default) or Gateway Fiber (two WANs);
`sudo dpkg-reconfigure tuxgate` changes the answer. A Cloud Gateway (such as the UCG Fiber) cannot be offered: it is
its own controller and cannot be adopted. After a change of model, remove the gateway in UniFi and adopt it again.

Then:

```bash
sudo tuxgate setup
```

Adopt the "Gateway Lite" in UniFi, check with `sudo tuxgate plan`, then:

```bash
sudo tuxgate enable
```

**Nothing changes on the network before `enable`.** Keep console access the first time. If you administer
the machine over the WAN, fill in `always_allow` in `/etc/tuxgate/gw.conf` first: the UniFi firewall blocks
everything coming from the Internet.

| Command | Effect |
|---|---|
| `tuxgate status` | mode, adoption, last result |
| `tuxgate plan -v` | what would be applied, with the nftables and dnsmasq rules |
| `tuxgate restore` | removes everything, restores the original network, goes back to simulation |

## Choosing the interfaces

At installation, menus ask for the LAN interface, the WAN and, on a Gateway Fiber, the second WAN. `tuxgate setup`
reuses the answers. To change them on a configured gateway:

```bash
sudo tuxgate restore                # back to simulation, the original network is restored
sudo dpkg-reconfigure tuxgate       # the menus again: gateway model, LAN, WAN, WAN2
sudo tuxgate setup                  # writes the new configuration (asks before replacing the old one)
```

The gateway then has to be adopted again: remove it in UniFi, adopt it, check with `sudo tuxgate plan` and run
`sudo tuxgate enable`. Without the menus: `sudo tuxgate setup --lan ens37 --wan ens33 --wan2 ens38`, adding
`--controller <address>`. `ip -br link` lists the interfaces.

## What is applied

Networks and VLANs, DHCP (including custom options, PXE boot and conflict checking: a value that cannot be checked
strictly is skipped with a warning), fixed leases, local DNS, IPv4 static routes, firewall (groups, states, ICMP, MAC,
ranges, interface wildcards such as `wgsrv+`), per-network traffic rules, port forwarding, NAT, WireGuard VPN
servers and clients.

WireGuard VPNs become the interfaces `wgsrv<N>` (servers) and `wgclt<N>` (clients). Keys are never passed as
command-line arguments. A VPN with invalid data is skipped and reported by `plan`, without blocking the rest.
The `wireguard-tools` package is required.

IPsec site-to-site tunnels (route based, UniFi "Site-to-Site VPN" with a remote gateway) become a VTI interface
`vti<N>` plus a strongSwan connection (`swanctl`, package `strongswan-swanctl`). UniFi's own routes and firewall
rules send the traffic of the other site through the interface. The pre-shared key goes to a file only root can
read (`/etc/swanctl/conf.d/tuxgate.conf`), never to a command line. Only IKEv1 or IKEv2 with a pre-shared key
and the following algorithms are accepted: AES-128/192/256, SHA-1/256/384/512, Diffie-Hellman groups 14 to 21.
A tunnel that asks for anything else (3DES, MD5, group 2 or 5, aggressive mode, a key with odd characters, an
IPv6 network, a hostname as remote address) is skipped and reported, and stays closed. strongSwan is told not to
install routes itself (`install_routes = no`, file `/etc/strongswan.d/tuxgate.conf`): with `0.0.0.0/0` on both
sides it would send everything into the tunnel. tuxgate starts `strongswan.service` when it is not running and
stops it again only if it started it. Keys and marks of the interface are chosen by tuxgate, not UniFi's.

OpenVPN (package `openvpn`) is applied in two forms. A site-to-site tunnel (UniFi "Site-to-Site VPN", OpenVPN,
static key) becomes the interface `tun<N>` with UniFi's tunnel addresses, a route to each remote network, and the
unit `openvpn-server@tuxgate-tun<N>`. Only UDP with AES-128/192/256-CBC is accepted. A VPN client (UniFi "VPN
Client", an uploaded `.ovpn` file) becomes `tunovpnc<N>` and `openvpn-client@tuxgate-tunovpnc<N>`. The uploaded
file is never used as it is: every line is checked against a list of allowed directives and a new file is written.
Anything that could run a command or read a file (`up`, `down`, `plugin`, `script-security`, `config`, a path
instead of an inline `<ca>` block, ...) or any unknown directive closes that VPN, with the directive named in the
warning. Routes, DNS servers and default gateway asked by the file or the server are ignored: traffic only enters
a client through UniFi's policy routes. Keys and passwords go to files only root can read. Not handled: OpenVPN
server mode (user accounts and certificates), encrypted private keys, bridged (`tap`) tunnels.

Known limit: the gateway does not yet announce policy routing to the controller, which therefore sends no traffic
route. A VPN client connects and the network of its tunnel is reachable, but no other traffic is sent into it.

Policy-based routing into a WireGuard or OpenVPN client (UniFi "traffic routes") is applied: matching packets are marked
by nftables and sent to a dedicated routing table. In strict mode a blackhole route blocks that traffic if the
VPN goes down, instead of letting it leave unencrypted through the WAN. A rule that cannot be translated, or
that targets a disabled or unmanaged tunnel, causes the whole configuration to be rejected for the same reason.
Routing out of the WAN, which the system already does, is left alone. tuxgate uses the packet marks
`0x7e000000` to `0x7e00ffff` and the `ip rule` priorities 11000 to 11999.

Switch ports: when UniFi describes a switch (`switch0`), it becomes a VLAN-aware Linux bridge. Each port gets its
native VLAN (untagged) and its tagged VLANs, so access and trunk ports behave as set in UniFi. Map every port in
`[ports]` (`eth2 = enp3s0`); an unmapped port is ignored with a warning. A switch setting that tuxgate does not know,
a switch without VLANs, or a switch port that is also the WAN rejects the whole configuration. The emulated Gateway
Lite has a single LAN port, so a controller does not send a switch for it yet.

Country filtering: new connections from or to the countries chosen in UniFi are filtered on the WAN, before any other
rule, in IPv4 and IPv6; private ranges and `always_allow` are exempt. Nothing to set up: when filtering is first
enabled, tuxgate downloads DB-IP's free [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
database (IP geolocation by DB-IP, CC BY 4.0), and `tuxgate-geoip.timer` installs each new monthly edition. The machine
must be able to reach `download.db-ip.com`, which some DNS filters block. To use your own database instead (a CSV of
`first address,last address,country code` lines, possibly gzipped), set `database` in a `[geoip]` section of `gw.conf`
and restart the service after replacing it. UniFi's direction (both, incoming,
outgoing) is followed, and "allow" lets only the listed countries through. Without a database the whole
configuration is rejected; after a failed download it is retried every 10 minutes.

Intrusion detection: when IDS/IPS is enabled in UniFi, tuxgate runs Suricata on the chosen local networks, listening
passively, as a UniFi gateway does in alert mode. Nothing to set up: the package installs Suricata, downloads the
rules when IDS/IPS is first enabled and updates them every day (`tuxgate-rules.timer`). The `suricata.service` of the
distribution is disabled at installation unless its configuration was edited. Alerts go to `/var/log/suricata/`.
**Nothing is blocked**: UniFi's blocking mode, its Tor and IP reputation block lists, suppressed signatures and the choice of rule
categories are not applied (all the installed rules are used). Inspection costs CPU and memory.

UPnP and NAT-PMP, the IGMP proxy (IPTV) and the mDNS relay between networks are provided by `miniupnpd`, `igmpproxy`
and `avahi-daemon`, installed with the package (their own `miniupnpd` and `igmpproxy` services are disabled at
installation). UPnP keeps UniFi's secure mode and deny rules; ports are opened on the WAN only, and `miniupnpd` may refuse to open any if the WAN address is private (double NAT). A setting tuxgate does
not understand, such as an mDNS service filter, leaves that service off with a warning.

Internet provider: the name of each WAN's provider (with its AS number and city) is shown in UniFi. tuxgate asks
through that WAN, every six hours, the service UniFi gateways use (`geo.svc.ui.com`, run by Ubiquiti and undocumented),
or `ipinfo.io` when it does not answer: these services see the public address of each line. Their name is resolved by the DNS servers set for that WAN
in UniFi, when there are some. To turn it off,
add `lookup = no` under `[isp]` in `/etc/tuxgate/gw.conf` and restart `tuxgate-inform`.

Speed test: UniFi's speed test runs `speedtest-cli` (Ookla's speedtest.net servers, installed with the package). It
goes through the WAN it is asked for, so each line is measured separately.

Smart Queues: the download and upload rates set in UniFi for a WAN are enforced with `htb` and `fq_codel`, which
keeps latency low while the link is busy (download goes through an `ifb` device). Shaping costs CPU.
Network 11.1.69 only sends the rates of the first WAN: the second one is not shaped.

Client traffic: the controller receives how much each client downloads from and sends to the Internet (IPv4 only,
counted by nftables; the counters restart when a new configuration is applied). In UniFi, "Traffic Identification"
must be on to show it in the topology. Applications are not identified.

Domain blocking: the domains blocked in UniFi for a network or a device are enforced by a filtering `dnsmasq` to which
the clients' DNS queries (port 53) are redirected. Encrypted DNS (DoH, DoT) bypasses it.

Family filter: UniFi's `FAMILY` category is approximated with Cloudflare's family resolver (`1.1.1.3`, malware and adult
content). The filtered clients' DNS queries then go to Cloudflare, except local names and the domains allowed in UniFi.
The classification differs from Ubiquiti's; the category alone does not force SafeSearch.

Other categories: `ADULT`, `PORNOGRAPHY`, `GAMBLING` and `SOCIAL_NETWORKS` (lists of
[StevenBlack/hosts](https://github.com/StevenBlack/hosts)), `ADVERTISEMENT` and `PHISHING` (lists of
[The Block List Project](https://github.com/blocklistproject/Lists)) are blocked by name, with public lists that differ
from Ubiquiti's classification. Nothing to set up: a list is downloaded when its category is first used, then renewed
weekly. A list that cannot be downloaded rejects the configuration (retried every 10 minutes). Large lists take memory.
Any other category rejects the configuration: remove it in UniFi.

Safe Search (Google, YouTube in strict restricted mode, Bing) answers the engines' own names with the restricted
addresses they publish. The addresses and Google's national domains are downloaded when first enabled, then renewed
weekly. Like the rest of DNS filtering, it does not apply to a browser that uses DNS over HTTPS.

A schedule on a content filtering rule is not supported and rejects the configuration: set it to "Always".

UniFi only sends content filtering to a gateway that claims to support it, which tuxgate does. Check with
`sudo tuxgate plan`, which lists "DNS filtering" when the rules arrive.

IPv6 on local networks: static addresses, and router advertisements (`ra-only` mode) sent by dnsmasq for the /64
present on the interface, together with the IPv6 DNS servers of the DHCP server. That prefix may come from a prefix delegation (see below). tuxgate never removes an address it did not add
itself. Turning IPv6
on enables IPv6 forwarding and sets `accept_ra=2` on the WAN, so that it keeps learning its own route;
`tuxgate restore` puts the previous values back. If dnsmasq rejects the advertisements they are disabled with a
warning, and the rest of the configuration is applied.

WAN interfaces: in `apply` mode, tuxgate configures the WANs that UniFi sets up as DHCP or with a fixed IPv4 address
and gateway, with one systemd-networkd file per WAN (`/etc/systemd/network/50-tuxgate-wan-<interface>.network`;
systemd-networkd is enabled if needed). The metric of its default route follows the priority UniFi gives the WAN. A
WAN is taken over only when nothing else manages it: an entry in ifupdown (`/etc/network/interfaces`), netplan,
NetworkManager, a systemd-networkd file of your own, or an address set by hand keeps the interface as it is, with a
warning that names what manages it, so that the machine is never cut off from the interface it is administered
through. To hand a WAN over to UniFi, remove its entry from that other manager first. A WAN behind a VLAN
(for example `eth6.832`) is created by tuxgate, with the VLAN id and the parent port UniFi gives; map the parent port in
`[ports]`. The MAC override and the DHCP options 60 (vendor class) and 77 (user class), when they are plain text, are
sent too. Any other option, such as the option 90 (authentication, in bytes) that some providers require, cannot be
sent by systemd-networkd: it is reported and not applied. When UniFi sets the IPv6 of a WAN as DHCPv6, tuxgate also starts the DHCPv6 client of systemd-networkd on it and
accepts the router advertisements, even though this machine forwards IPv6. PPPoE and the other IPv6 modes of a WAN
(fixed address, prefix size) are not applied; those WANs stay with the system. A WAN that UniFi sets up as DHCP
and that has no IPv4 address (unplugged cable, silent DHCP server, or another manager that gave none) is reported by
`tuxgate plan` and in the status after applying, without rejecting the configuration.

WAN failover: when UniFi lists several WANs, map each of them in `[ports]` (for `eth6.832`, map `eth6`); each one needs
its own default route (different metrics), which tuxgate gives the WANs it configures. In `apply` mode tuxgate pings through
every WAN and sends the traffic through the first healthy one, by UniFi priority, using two routes (`0.0.0.0/1`
and `128.0.0.0/1`) that leave the system's routes untouched. A link goes down after 3 failed probes and comes back
after 5 successful ones; these thresholds differ from UniFi's. A probe succeeds when a ping or a DNS query gets an
answer. The "Internet Verification Server" of UniFi (gateway settings, Advanced) is the host pinged: a server chosen
there is the only one used, while the default one, `ping.ui.com`, is backed by `1.1.1.1`. "DNS Verification" gives
the DNS servers and the domain of the queries, sent through each WAN; controllers that announce the older firmware
format (the emulated Gateway Fiber announces 6.0.19) do not send it.

IPv6 fails over the same way (`::/1` and `8000::/1`), on the WANs where UniFi turns IPv6 on, with its own health: a
link can stay in use for IPv4 while IPv6 has moved. The host pinged is the server chosen in UniFi when it is a name or
an IPv6 address, else `2606:4700:4700::1111` and `2001:4860:4860::8888`; "DNS Verification" is IPv4 only. Public IPv6
addresses belong to one provider: after a switch, clients only keep their IPv6 access where UniFi translates the
addresses (NAT66). Other gateway settings (Advanced) are applied
only when they differ from UniFi's defaults, so a machine keeps its own settings until a value is chosen: "ARP Cache
Timeout" (`base_reachable_time_ms` of the networks and the WANs), "Auto Firewall State Timeouts" turned off (the
`nf_conntrack_*timeout*` settings of the kernel) and the NTP servers (a drop-in file of `systemd-timesyncd`, which
must be the time service). Going back to the default gives the original value back for the kernel settings and
removes the drop-in file. MSS Clamping and the connection tracking modules are not applied: a controller that
announces 6.0.19 does not send the MSS value, and the modules are left to the kernel. The emulated Gateway Lite has a single WAN port, so
a controller does not send a second WAN for it. `tuxgate setup --wan2 <interface>` presents instead the model of
a Gateway Fiber (UXG-Fiber): WAN1 is `eth4`, WAN2 is `eth5` (`[general] wan` and `wan2`, and `[ports]` are written for
you; an installation made when WAN2 was `eth6` must run `tuxgate setup` again). UniFi Network 11.1.69 adopts it and
then configures `eth5` as the second WAN. The second interface needs a link before WAN2 is set in UniFi: a port
without a link is announced unplugged, and the controller refuses to remap it to a WAN. Its other ports have no
Linux interface, which `plan` reports. The emulator's own start-up log warns that the WAN is not on `eth1`; that
warning is expected here.

IPv6 prefix delegation is done by systemd-networkd, which must already manage the WAN interface with DHCPv6
enabled (`DHCP=yes` or `ipv6`). When the controller asks the WAN for a prefix, tuxgate adds a drop-in next to the
WAN's `.network` file carrying the requested size, and one `50-tuxgate-<interface>.network` file per local network
taking a /64 of it (the number in the interface name picks the /64, so `br20` gets subnet 20). Router advertisements
stay with dnsmasq. The WAN's own file is never edited, and if networkd is not running or does not manage the WAN,
nothing is written and the failure is reported. `tuxgate restore` removes these files.

## What is not

- **WAN**: the Internet addresses (DHCP, static, PPPoE) are still configured by the system. No load balancing.
- **VPNs** other than WireGuard servers and clients, IPsec site-to-site (route based, pre-shared key), OpenVPN
  site-to-site (static key) and OpenVPN clients: OpenVPN server mode, policy-based IPsec, IPsec with certificates, WireGuard site-to-site and Teleport (which goes through the
  Ubiquiti cloud). `plan` reports them when enabled. MSS clamping is not applied.
  Policy-based routing towards a second WAN (such as a 4G backup) and over IPv6 is not handled either.
- **IPv6** beyond the above: DHCPv6, the router-advertisement modes other than `ra-only`, delegated prefixes
  other than a /64 per local network. Static IPv6 routes and IPv6 NAT (DNAT/SNAT to a single
  address, only for rules marked `v6only`) are applied; a gateway of the other IP family skips the route.
- Blocking by the IDS/IPS, traffic priority queues (QoS rules), guest portal, filtering by application, content categories other than those listed above.
- Guests have no Internet access as long as `[guest] authorized` is `none`.
- Passwords and SSH accounts sent by UniFi are deliberately ignored.

UniFi shows a configuration as applied even if this machine rejected it: `tuxgate status` is authoritative.

## Safeguards

- A **block** rule that cannot be translated causes the whole configuration to be rejected; the previous one
  stays in place.
- If the controller becomes unreachable right after a configuration is applied, the previous one is restored
  automatically.
- The last valid firewall is loaded at boot, before the network comes up.
- Uninstalling the package restores the network to its original state.

Another firewall (ufw, Docker) stacks on top of this one and can break routing; `plan` reports it. The chains of
tuxgate, ufw and iptables-nft sit at the same hook and priority: all of them are evaluated and a drop or reject in
any one wins, whatever the others accept. So `setup`, `plan`, `status` and the service name what they find (ufw,
firewalld, iptables rules outside ufw), and `enable` refuses to start while ufw or firewalld is active: turn it off
(`sudo ufw disable`), let tuxgate do it with `enable --disable-ufw` (ufw only; `tuxgate restore`, which removing
the package runs too, turns it on again, and a configuration that fails to apply gives it back at once), or pass
`--allow-other-firewall` to accept the risk. Apart from that option tuxgate never changes them, and it does not
import their rules: a port opened by ufw is not carried over, so check that SSH is still reachable (`always_allow`).
The `dnsmasq.service` of the distribution (full `dnsmasq` package) is disabled at installation if it was never
configured; while it runs, it keeps the DNS and DHCP of tuxgate from starting, and `plan` and `status` report it.
The LAN must not also be configured by NetworkManager.

## Development

```bash
packaging/build.sh
```

```bash
python3 -m unittest tests.test_translate
```

`vendor/emulator` is an unmodified copy of [amd989/unifi-gateway](https://github.com/amd989/unifi-gateway) (MIT).
