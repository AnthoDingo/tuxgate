# tuxgate

[English](README.md)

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

## Choisir les interfaces

À l'installation, des menus demandent l'interface LAN, le WAN et, sur une Gateway Fiber, le second WAN.
`tuxgate setup` reprend ces réponses. Pour les changer sur une passerelle déjà configurée :

```bash
sudo tuxgate restore                # retour en simulation, le réseau d'origine est rétabli
sudo dpkg-reconfigure tuxgate       # de nouveau les menus : modèle, LAN, WAN, WAN2
sudo tuxgate setup                  # écrit la nouvelle configuration (demande avant de remplacer l'ancienne)
```

La passerelle doit ensuite être adoptée de nouveau : supprimez-la dans UniFi, adoptez-la, contrôlez avec
`sudo tuxgate plan` puis lancez `sudo tuxgate enable`. Sans les menus :
`sudo tuxgate setup --lan ens37 --wan ens33 --wan2 ens38`, avec en plus `--controller <adresse>`.
`ip -br link` liste les interfaces.

## Ce qui est appliqué

Réseaux et VLAN, DHCP (avec les options personnalisées, le démarrage PXE et la vérification de conflit : une valeur
qui ne peut pas être contrôlée strictement est ignorée avec un avertissement), baux fixes, DNS local, routes statiques IPv4, pare-feu (groupes, états, ICMP, MAC,
plages, jokers d'interface comme `wgsrv+`), règles de trafic par réseau, redirections de ports, NAT, serveurs
et clients VPN WireGuard.

Les VPN WireGuard deviennent les interfaces `wgsrv<N>` (serveurs) et `wgclt<N>` (clients). Les clés ne
passent jamais en argument de commande. Un VPN aux données invalides est ignoré, signalé par `plan`, sans
bloquer le reste. Le paquet `wireguard-tools` est requis.

Les tunnels IPsec site à site (basés sur les routes, « Site-to-Site VPN » d'UniFi avec une passerelle distante)
deviennent une interface VTI `vti<N>` et une connexion strongSwan (`swanctl`, paquet `strongswan-swanctl`). Les
routes et les règles de pare-feu d'UniFi envoient le trafic de l'autre site dans l'interface. La clé pré-partagée
va dans un fichier lisible par root seul (`/etc/swanctl/conf.d/tuxgate.conf`), jamais dans une ligne de commande.
Seuls IKEv1 ou IKEv2 avec clé pré-partagée et ces algorithmes sont acceptés : AES-128/192/256, SHA-1/256/384/512,
groupes Diffie-Hellman 14 à 21. Un tunnel qui demande autre chose (3DES, MD5, groupe 2 ou 5, mode agressif, clé aux
caractères inhabituels, réseau IPv6, nom d'hôte comme adresse distante) est ignoré et signalé : il reste fermé.
On dit à strongSwan de ne pas installer de routes lui-même (`install_routes = no`, fichier
`/etc/strongswan.d/tuxgate.conf`) : avec `0.0.0.0/0` des deux côtés, il enverrait tout dans le tunnel. tuxgate
démarre `strongswan.service` s'il ne tourne pas, et ne l'arrête que s'il l'a démarré. Les clés et les marques de
l'interface sont choisies par tuxgate, pas celles d'UniFi.

OpenVPN (paquet `openvpn`) est appliqué sous deux formes. Un tunnel site à site (« Site-to-Site VPN » d'UniFi,
OpenVPN, clé statique) devient l'interface `tun<N>` avec les adresses de tunnel d'UniFi, une route vers chaque
réseau distant et l'unité `openvpn-server@tuxgate-tun<N>`. Seul UDP avec AES-128/192/256-CBC est accepté. Un client
VPN (« VPN Client » d'UniFi, un fichier `.ovpn` téléversé) devient `tunovpnc<N>` et
`openvpn-client@tuxgate-tunovpnc<N>`. Le fichier téléversé n'est jamais utilisé tel quel : chaque ligne est
confrontée à une liste de directives autorisées et un nouveau fichier est écrit. Tout ce qui pourrait exécuter une
commande ou lire un fichier (`up`, `down`, `plugin`, `script-security`, `config`, un chemin à la place d'un bloc
`<ca>` inclus, …) et toute directive inconnue ferment ce VPN, la directive étant nommée dans l'avertissement. Les
routes, serveurs DNS et passerelle par défaut demandés par le fichier ou le serveur sont ignorés : le trafic
n'entre dans un client que par les routes de trafic d'UniFi. Les clés et mots de passe vont dans des fichiers
lisibles par root seul. Non géré : le serveur OpenVPN (comptes et certificats), les clés privées chiffrées, les
tunnels pontés (`tap`).

Limite connue : la passerelle n'annonce pas encore le routage par politique au contrôleur, qui n'envoie donc aucune
route de trafic. Un client VPN se connecte et le réseau de son tunnel est joignable, mais aucun autre trafic n'y
est envoyé.

Le routage par politique vers un client WireGuard ou OpenVPN (les « routes de trafic » d'UniFi) est appliqué : les paquets
concernés sont marqués par nftables puis envoyés vers une table de routage dédiée. En mode strict, une route
« trou noir » bloque ce trafic si le VPN tombe, au lieu de le laisser sortir en clair par le WAN. Une règle
intraduisible, ou qui vise un tunnel désactivé ou non géré, fait refuser toute la configuration pour la même
raison. Une sortie par le WAN, que le système assure déjà, est laissée telle quelle. tuxgate utilise les marques
de paquet `0x7e000000` à `0x7e00ffff` et les priorités `ip rule` 11000 à 11999.

Ports de switch : quand UniFi décrit un switch (`switch0`), il devient un pont Linux avec filtrage VLAN. Chaque port
reçoit son VLAN natif (non étiqueté) et ses VLAN étiquetés : les ports access et trunk se comportent comme réglés dans
UniFi. Déclarez chaque port dans `[ports]` (`eth2 = enp3s0`) ; un port non déclaré est ignoré avec un avertissement.
Un réglage de switch inconnu de tuxgate, un switch sans VLAN ou un port de switch qui est aussi le WAN font refuser
toute la configuration. La Gateway Lite émulée n'a qu'un port LAN : le contrôleur ne lui envoie pas encore de switch.

Filtrage par pays : les nouvelles connexions venant des pays choisis dans UniFi, ou allant vers eux, sont filtrées sur
le WAN avant toute autre règle, en IPv4 et en IPv6 ; les plages privées et `always_allow` sont exemptées. Rien à
préparer : à la première activation, tuxgate télécharge la base gratuite
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) (géolocalisation IP par DB-IP, CC BY 4.0), et
`tuxgate-geoip.timer` installe chaque nouvelle édition mensuelle. La machine doit pouvoir joindre
`download.db-ip.com`, que certains filtres DNS bloquent. Pour utiliser votre propre base (un CSV de lignes
`première adresse,dernière adresse,code pays`, éventuellement compressé en gzip), indiquez `database` dans une section
`[geoip]` de `gw.conf` et redémarrez le service après l'avoir remplacée. Le sens choisi dans UniFi (les deux,
entrant, sortant) est suivi, et « autoriser » ne laisse passer que les pays listés. Sans base, toute la
configuration est refusée ; après un échec de téléchargement, elle est réessayée
toutes les 10 minutes.

Détection d'intrusion : quand l'IDS/IPS est activé dans UniFi, tuxgate lance Suricata sur les réseaux locaux choisis, en
écoute passive, comme une passerelle UniFi en mode alerte. Rien à préparer : le paquet installe Suricata, télécharge les
règles à la première activation de l'IDS/IPS et les met à jour chaque jour (`tuxgate-rules.timer`). Le
`suricata.service` de la distribution est désactivé à l'installation, sauf si sa configuration a été modifiée. Les
alertes vont dans `/var/log/suricata/`. **Rien n'est bloqué** : le mode blocage d'UniFi, ses listes de blocage Tor et de réputation IP, les
signatures ignorées et le choix des catégories de règles ne sont pas appliqués (toutes les règles installées servent).
L'inspection consomme du processeur et de la mémoire.

L'UPnP et NAT-PMP, le proxy IGMP (IPTV) et le relais mDNS entre réseaux sont assurés par `miniupnpd`, `igmpproxy` et
`avahi-daemon`, installés avec le paquet (les services `miniupnpd` et `igmpproxy` de la distribution sont désactivés à
l'installation). L'UPnP reprend le mode sécurisé et les règles de refus d'UniFi ; les ports ne s'ouvrent que sur le WAN, et `miniupnpd` peut refuser d'en ouvrir si l'adresse du WAN
est privée (double NAT).
Un réglage que tuxgate ne comprend pas, comme un filtre de services mDNS, laisse le service arrêté avec un
avertissement.

Fournisseur d'accès : le nom du fournisseur de chaque WAN (avec son numéro d'AS et la ville) est affiché dans UniFi.
tuxgate interroge à travers ce WAN, toutes les six heures, le service qu'utilisent les passerelles UniFi
(`geo.svc.ui.com`, d'Ubiquiti, non documenté), ou `ipinfo.io` s'il ne répond pas : ces services voient donc l'adresse
publique de chaque ligne. Leur nom est demandé aux serveurs DNS saisis pour ce WAN dans UniFi, s'il y en a. Pour le désactiver, ajoutez `lookup = no` sous `[isp]` dans `/etc/tuxgate/gw.conf` puis redémarrez
`tuxgate-inform`.

Test de débit : le test d'UniFi lance `speedtest-cli` (serveurs speedtest.net d'Ookla, installé avec le paquet). Il
passe par le WAN demandé : chaque ligne est mesurée séparément.

Smart Queues : les débits descendant et montant réglés dans UniFi pour un WAN sont imposés avec `htb` et `fq_codel`, ce
qui garde une latence basse quand la ligne est chargée (le trafic descendant passe par une interface `ifb`). La mise en
forme du trafic consomme du processeur. Network 11.1.69 n'envoie que les débits du premier WAN : le second n'est pas
limité.

Trafic des clients : le contrôleur reçoit ce que chaque client télécharge d'Internet et y envoie (IPv4 seulement,
compté par nftables ; les compteurs repartent de zéro quand une nouvelle configuration est appliquée). Dans UniFi,
« Traffic Identification » doit être activé pour l'afficher dans la topologie. Les applications ne sont pas
identifiées.

Blocage de domaines : les domaines bloqués dans UniFi pour un réseau ou un appareil sont appliqués par un `dnsmasq`
filtrant vers lequel les requêtes DNS des clients (port 53) sont redirigées. Le DNS chiffré (DoH, DoT) le contourne.

Filtre familial : la catégorie `FAMILY` d'UniFi est approchée avec le résolveur familial de Cloudflare (`1.1.1.3`,
logiciels malveillants et contenu pour adultes). Les requêtes DNS des clients filtrés partent alors chez Cloudflare,
sauf les noms locaux et les domaines autorisés dans UniFi. Le classement diffère de celui d'Ubiquiti, et la
catégorie seule n'impose pas SafeSearch.

Autres catégories : `ADULT`, `PORNOGRAPHY`, `GAMBLING` et `SOCIAL_NETWORKS` (listes de
[StevenBlack/hosts](https://github.com/StevenBlack/hosts)), `ADVERTISEMENT` et `PHISHING` (listes de
[The Block List Project](https://github.com/blocklistproject/Lists)) sont bloquées par nom de domaine, avec des listes
publiques qui diffèrent du classement d'Ubiquiti. Rien à préparer : une liste est téléchargée à la première utilisation
de sa catégorie, puis renouvelée chaque semaine. Une liste impossible à télécharger fait refuser la configuration
(réessayée toutes les 10 minutes). Les grandes listes consomment de la mémoire. Toute autre catégorie fait refuser la
configuration : retirez-la dans UniFi.

Safe Search (Google, YouTube en mode restreint strict, Bing) : les noms de ces moteurs reçoivent les adresses
restreintes qu'ils publient. Ces adresses et les domaines nationaux de Google sont téléchargés à la première activation,
puis renouvelés chaque semaine. Comme tout le filtrage DNS, il ne s'applique pas à un navigateur qui utilise le DNS
sur HTTPS.

La planification d'une règle de filtrage de contenu n'est pas gérée et fait refuser la configuration : choisir
« Always ».

UniFi n'envoie le filtrage de contenu qu'à une passerelle qui annonce le gérer, ce que fait tuxgate. Vérifier avec
`sudo tuxgate plan`, qui indique « DNS filtering » quand les règles arrivent.

IPv6 sur les réseaux locaux : adresses statiques, et annonces de routeur (mode `ra-only`) émises par dnsmasq pour
le /64 présent sur l'interface, avec les serveurs DNS IPv6 du serveur DHCP. Ce préfixe peut venir d'une délégation de préfixe (voir plus bas). tuxgate ne retire
jamais une adresse qu'il n'a pas ajoutée lui-même.
Activer l'IPv6 active le routage IPv6 et met `accept_ra=2` sur le WAN, pour qu'il continue d'apprendre sa propre
route ; `tuxgate restore` remet les valeurs précédentes. Si dnsmasq refuse les annonces, elles sont désactivées
avec un avertissement et le reste de la configuration est appliqué.

Interfaces WAN : en mode `apply`, tuxgate configure les WAN qu'UniFi règle en DHCP ou avec une adresse IPv4 fixe et
sa passerelle, avec un fichier systemd-networkd par WAN (`/etc/systemd/network/50-tuxgate-wan-<interface>.network` ;
systemd-networkd est activé au besoin). La métrique de sa route par défaut suit la priorité qu'UniFi donne au WAN. Un
WAN n'est repris que si rien d'autre ne le gère : une entrée ifupdown (`/etc/network/interfaces`), netplan,
NetworkManager, un fichier systemd-networkd à vous ou une adresse posée à la main laissent l'interface telle quelle,
avec un avertissement qui nomme ce qui la gère, pour ne jamais couper la machine de l'interface par laquelle on
l'administre. Pour confier un WAN à UniFi, retirez d'abord son entrée de cet autre gestionnaire. Un WAN derrière un VLAN
(par exemple `eth6.832`) est créé par tuxgate, avec l'identifiant de VLAN et le port parent donnés par UniFi ; associez
le port parent dans `[ports]`. Le changement d'adresse MAC et les options DHCP 60 (classe de fournisseur) et 77 (classe
d'utilisateur), quand ce sont des textes simples, sont envoyés aussi. Toute autre option, comme l'option 90
(authentification, en octets) qu'exigent certains fournisseurs, ne peut pas être envoyée par systemd-networkd : elle
est signalée et non appliquée. Quand UniFi règle l'IPv6 d'un WAN en DHCPv6, tuxgate démarre aussi le client DHCPv6 de systemd-networkd sur ce WAN et
accepte les annonces de routeur, même si cette machine route l'IPv6. Le PPPoE et les autres modes IPv6 d'un WAN
(adresse fixe, taille de préfixe) ne sont pas appliqués ; ces WAN restent au système.
Un WAN qu'UniFi règle en DHCP et qui n'a pas d'adresse IPv4 (câble débranché, serveur DHCP muet, ou autre gestionnaire
qui n'en a pas donné) est signalé par `tuxgate plan` et dans le statut après application, sans refuser la configuration.

Bascule entre WAN : quand UniFi déclare plusieurs WAN, associez chacun dans `[ports]` (pour `eth6.832`, associez
`eth6`) ; chacun a besoin de sa propre route par défaut (métriques différentes), que tuxgate donne aux WAN qu'il
configure. En mode `apply`, tuxgate envoie des ping par chaque WAN et fait passer le trafic par le premier qui répond, dans
l'ordre de priorité d'UniFi, au moyen de deux routes (`0.0.0.0/1` et `128.0.0.0/1`) qui laissent intactes celles
du système. Un lien est déclaré hors service après 3 sondes en échec et rétabli après 5 réussies ; ces seuils
diffèrent de ceux d'UniFi. Une sonde réussit quand un ping ou une requête DNS obtient une réponse. Le « Internet
Verification Server » d'UniFi (réglages de la gateway, Advanced) est l'hôte interrogé par ping : un serveur choisi
là est le seul utilisé, alors que celui par défaut, `ping.ui.com`, est doublé par `1.1.1.1`. « DNS Verification »
donne les serveurs DNS et le domaine des requêtes, envoyées par chaque WAN ; les contrôleurs qui annoncent l'ancien
format de firmware (la Gateway Fiber émulée annonce 6.0.19) ne l'envoient pas.

L'IPv6 bascule de la même façon (`::/1` et `8000::/1`), sur les WAN où UniFi active l'IPv6, avec son propre état : un
lien peut rester utilisé en IPv4 alors que l'IPv6 est passé sur l'autre. L'hôte sondé est le serveur choisi dans UniFi
s'il s'agit d'un nom ou d'une adresse IPv6, sinon `2606:4700:4700::1111` et `2001:4860:4860::8888` ; « DNS
Verification » est en IPv4 seulement. Les adresses IPv6 publiques appartiennent à un fournisseur : après une bascule,
les clients ne gardent leur accès IPv6 que si UniFi traduit les adresses (NAT66). Les autres réglages de la gateway
(Advanced) ne sont appliqués que s'ils diffèrent des valeurs par défaut d'UniFi, si bien qu'une machine garde ses
propres réglages tant qu'aucune valeur n'est choisie : « ARP Cache Timeout » (`base_reachable_time_ms` des réseaux
et des WAN), « Auto Firewall State Timeouts » décoché (les réglages `nf_conntrack_*timeout*` du noyau) et les
serveurs NTP (un fichier drop-in de `systemd-timesyncd`, qui doit être le service de l'heure). Revenir à la valeur
par défaut rend sa valeur d'origine au noyau et retire le fichier drop-in. Le MSS Clamping et les modules de suivi
de connexions ne sont pas appliqués : un contrôleur qui annonce 6.0.19 n'envoie pas la valeur du MSS, et les modules
restent à la main du noyau. La Gateway Lite émulée n'a qu'un port WAN : un contrôleur ne lui envoie pas de second
WAN. `tuxgate setup --wan2 <interface>` présente à la place une Gateway Fiber (UXG-Fiber) : le WAN1 est `eth4`, le WAN2
`eth5` (`[general] wan` et `wan2`, ainsi que `[ports]`, sont écrits pour vous ; une installation faite quand le WAN2
était `eth6` doit relancer `tuxgate setup`). UniFi Network 11.1.69 l'adopte, puis configure `eth5` comme second WAN.
La seconde interface doit avoir un lien avant de définir le WAN2 dans UniFi : un port sans lien est annoncé débranché,
et le contrôleur refuse de le réattribuer en WAN. Ses autres ports n'ont pas d'interface Linux, ce que `plan` signale.
Le journal de démarrage de l'émulateur signale que le WAN n'est pas sur `eth1` ; cet avertissement est normal ici.

À l'installation, le paquet demande quelle passerelle présenter : Gateway Lite (un WAN, par défaut) ou Gateway Fiber
(deux WAN) ; `sudo dpkg-reconfigure tuxgate` change la réponse. Une Cloud Gateway (comme l'UCG Fiber) ne peut pas être
proposée : elle est son propre contrôleur et ne s'adopte pas. Après un changement de modèle, supprimez la passerelle
dans UniFi puis adoptez-la de nouveau.

La délégation de préfixe IPv6 est assurée par systemd-networkd, qui doit déjà gérer l'interface WAN avec DHCPv6
activé (`DHCP=yes` ou `ipv6`). Quand le contrôleur demande un préfixe au WAN, tuxgate ajoute un fichier
complémentaire (drop-in) à côté du fichier `.network` du WAN avec la taille demandée, et un fichier
`50-tuxgate-<interface>.network` par réseau local, qui prend un /64 de ce préfixe (le numéro du nom de l'interface
choisit le /64 : `br20` prend le sous-réseau 20). Les annonces de routeur restent à dnsmasq. Le fichier du WAN
n'est jamais modifié, et si networkd ne tourne pas ou ne gère pas le WAN, rien n'est écrit et l'échec est signalé.
`tuxgate restore` supprime ces fichiers.

## Ce qui ne l'est pas

- **WAN** : l'adresse Internet (DHCP, fixe, PPPoE) reste réglée par le système. Pas de répartition de charge.
- **VPN** autres que les serveurs et clients WireGuard, l'IPsec site à site (basé sur les routes, clé
  pré-partagée), l'OpenVPN site à site (clé statique) et les clients OpenVPN : serveur OpenVPN, IPsec basé sur les
  politiques, IPsec à certificats, WireGuard site à site et
  Teleport (qui passe par le cloud Ubiquiti). `plan` les signale s'ils sont activés. Le clamp MSS n'est pas appliqué.
  Le routage par politique vers un second WAN (une 4G de secours, par exemple) et en IPv6 n'est pas géré non plus.
- **IPv6** au-delà de ce qui précède : DHCPv6, les modes d'annonce de routeur autres que `ra-only`, les préfixes
  délégués autres qu'un /64 par réseau local. Les routes statiques IPv6 et le NAT IPv6
  (DNAT/SNAT vers une adresse unique, seulement pour les règles `v6only`) sont appliqués ; une passerelle de
  l'autre famille d'adresses fait omettre la route.
- Le blocage par l'IDS/IPS, les files de priorité (règles de QoS), le portail invité, le filtrage par application ou par
  catégorie de contenu autre que celles citées plus haut.
- Les invités n'ont pas Internet tant que `[guest] authorized` vaut `none`.
- Les mots de passe et comptes SSH envoyés par UniFi sont ignorés volontairement.

UniFi affiche une configuration comme appliquée même si cette machine l'a refusée : `tuxgate status` fait foi.

## Sécurités

- Une règle de **blocage** intraduisible fait refuser toute la configuration ; l'ancienne reste en place.
- Si le contrôleur devient injoignable juste après une application, retour automatique à la précédente.
- Le dernier pare-feu valide est chargé au démarrage avant le réseau.
- Désinstaller le paquet rend au réseau son état d'origine.

Un autre pare-feu (ufw, Docker) s'ajoute à celui-ci et peut couper le routage ; `plan` le signale. Les chaînes de
tuxgate, d'ufw et d'iptables-nft sont au même hook et à la même priorité : toutes sont évaluées et un drop ou un
reject de l'une l'emporte, quoi que les autres acceptent. Aussi `setup`, `plan`, `status` et le service nomment ce
qu'ils trouvent (ufw, firewalld, règles iptables hors ufw), et `enable` refuse de démarrer tant qu'ufw ou firewalld
est actif : désactivez-le (`sudo ufw disable`), laissez tuxgate le faire avec `enable --disable-ufw` (ufw seulement ;
`tuxgate restore`, que la suppression du paquet lance aussi, le réactive, et une configuration qui ne s'applique pas
le rend aussitôt), ou passez `--allow-other-firewall` pour accepter le risque. En dehors de cette option, tuxgate ne
les modifie jamais et n'importe pas leurs règles : un port ouvert par ufw n'est pas repris, vérifiez donc que SSH
reste joignable (`always_allow`).
Le `dnsmasq.service` de la distribution (paquet `dnsmasq` complet) est désactivé à l'installation s'il n'a jamais
été configuré ; tant qu'il tourne, il empêche le DNS et le DHCP de tuxgate de démarrer, et `plan` et `status` le
signalent.
Le LAN ne doit pas être aussi configuré par NetworkManager.

## Développement

```bash
packaging/build.sh
```

```bash
python3 -m unittest tests.test_translate
```

`vendor/emulator` est une copie non modifiée de [amd989/unifi-gateway](https://github.com/amd989/unifi-gateway) (MIT).
