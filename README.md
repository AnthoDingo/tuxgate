# tuxgate

Fait d'une machine Debian/Ubuntu une passerelle pilotée par UniFi : le contrôleur la voit comme une
Gateway Lite (UXG), et ce que vous réglez dans UniFi est appliqué ici.

Projet non affilié à Ubiquiti. Le protocole n'est pas documenté : une mise à jour d'UniFi peut le casser.

## Installation

```bash
sudo apt install ./tuxgate_0.1.0_all.deb
```

Le contrôleur, s'il doit tourner sur cette machine (environ 750 Mo, téléchargés chez Ubiquiti, SHA-256 vérifié) :

```bash
sudo tuxgate install-server
```

Puis :

```bash
sudo tuxgate setup
```

Adoptez la « Gateway Lite » dans UniFi, contrôlez avec `sudo tuxgate plan`, puis :

```bash
sudo tuxgate enable
```

**Rien n'est modifié sur le réseau avant `enable`.** Gardez un accès console la première fois. Si vous
administrez la machine par le WAN, renseignez d'abord `always_allow` dans `/etc/tuxgate/gw.conf` :
le pare-feu UniFi bloque tout ce qui arrive d'Internet.

| Commande | Effet |
|---|---|
| `tuxgate status` | mode, adoption, dernier résultat |
| `tuxgate plan -v` | ce qui serait appliqué, avec les règles nftables et dnsmasq |
| `tuxgate restore` | retire tout, rend le réseau d'origine, repasse en simulation |

## Ce qui est appliqué

Réseaux et VLAN, DHCP, baux fixes, DNS local, routes statiques IPv4, pare-feu (groupes, états, ICMP, MAC,
plages), règles de trafic par réseau, redirections de ports, NAT.

## Ce qui ne l'est pas

- **WAN** : l'adresse Internet (DHCP, fixe, PPPoE) reste réglée par le système. Un seul WAN.
- **IPv6** sur les réseaux locaux, VPN, IPS, QoS, UPnP, relais mDNS, portail invité, filtrage par application,
  domaine ou pays.
- Les invités n'ont pas Internet tant que `[guest] authorized` vaut `none`.
- Les mots de passe et comptes SSH envoyés par UniFi sont ignorés volontairement.

UniFi affiche une configuration comme appliquée même si cette machine l'a refusée : `tuxgate status` fait foi.

## Sécurités

- Une règle de **blocage** intraduisible fait refuser toute la configuration ; l'ancienne reste en place.
- Si le contrôleur devient injoignable juste après une application, retour automatique à la précédente.
- Le dernier pare-feu valide est chargé au démarrage avant le réseau.
- Désinstaller le paquet rend au réseau son état d'origine.

Un autre pare-feu (ufw, Docker) s'ajoute à celui-ci et peut couper le routage ; `plan` le signale.
Le LAN ne doit pas être aussi configuré par NetworkManager.

## Développement

```bash
packaging/build.sh
```

```bash
python3 -m unittest tests.test_translate
```

`vendor/emulator` est une copie non modifiée de [amd989/unifi-gateway](https://github.com/amd989/unifi-gateway) (MIT).
