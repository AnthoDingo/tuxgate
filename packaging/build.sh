#!/bin/sh
# Construit dist/tuxgate_<version>_all.deb
set -e
cd "$(dirname "$0")/.."
V=$(sed -n "s/^__version__ = '\(.*\)'/\1/p" tuxgate/__init__.py)
R=$(mktemp -d); trap 'rm -rf "$R"' EXIT; chmod 755 "$R"
L=$R/usr/lib/tuxgate; D=$R/usr/share/doc/tuxgate
mkdir -p "$L" "$D" "$R/usr/lib/systemd/system" "$R/usr/bin" "$R/DEBIAN" dist
cp -r tuxgate vendor/emulator vendor/shim "$L/"
find "$L" -name __pycache__ -prune -exec rm -r {} +
cp packaging/systemd/*.service packaging/systemd/*.timer "$R/usr/lib/systemd/system/"
cat > "$R/usr/bin/tuxgate" <<'W'
#!/bin/sh
PYTHONPATH=/usr/lib/tuxgate exec /usr/bin/python3 -B -m tuxgate "$@"
W
cp README.md "$D/"
{ echo "tuxgate : licence MIT"; echo; echo "Fichiers emulator/ : https://github.com/amd989/unifi-gateway"; echo; cat vendor/emulator/LICENSE; } > "$D/copyright"
cp packaging/postinst packaging/prerm packaging/postrm packaging/config packaging/templates "$R/DEBIAN/"
find "$R" -type d -exec chmod 755 {} +; find "$R" -type f -exec chmod 644 {} +
chmod 755 "$R/usr/bin/tuxgate" "$R"/DEBIAN/p* "$R/DEBIAN/config"
cat > "$R/DEBIAN/control" <<C
Package: tuxgate
Version: $V
Architecture: all
Maintainer: tuxgate <root@localhost>
Installed-Size: $(du -sk "$R/usr" | cut -f1)
Depends: debconf (>= 0.5) | debconf-2.0, python3 (>= 3.9), python3-psutil, python3-pycryptodome, nftables, iproute2, wireguard-tools, strongswan-swanctl, charon-systemd, openvpn, procps, dnsmasq-base, iputils-ping, conntrack, ca-certificates, systemd, suricata, suricata-update, miniupnpd-nftables, igmpproxy, avahi-daemon, speedtest-cli
Recommends: podman, slirp4netns, uidmap
Section: net
Priority: optional
Description: Linux piloté comme une passerelle UniFi
 Présente la machine à un contrôleur UniFi comme une Gateway Lite (UXG), et
 applique la configuration reçue : VLAN, routes, VPN WireGuard, pare-feu et NAT
 (nftables), DHCP et DNS (dnsmasq). Projet non affilié à Ubiquiti.
C
dpkg-deb --root-owner-group --build "$R" "dist/tuxgate_${V}_all.deb"
