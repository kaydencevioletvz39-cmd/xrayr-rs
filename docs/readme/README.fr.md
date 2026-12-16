# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](../../LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](../../README.md) | [English](README.en.md) | [Français](README.fr.md) | [Italiano](README.it.md) | [Deutsch](README.de.md) | [Español](README.es.md)

**Framework de gestion de backends Xray-core multi-panneaux · Réécriture en Rust · Version 0.9.5**

XrayR-rs est une réécriture en Rust de [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR) (Go). Il conserve la même
structure de `config.yml`, les mêmes 7 protocoles d'API de panneaux (le protocole V2board est également compatible
avec Xboard), les mêmes règles de tags d'inbound et la même arborescence de certificats que l'amont, mais il
remplace l'xray-core auparavant embarqué par une architecture **processus `xray` externe + contrôle gRPC local** :
le processus Rust gère le plan de contrôle (API du panneau, génération de configuration, certificats, synchronisation
des utilisateurs, comptage et remontée du trafic, appareils en ligne, règles d'audit), tandis que xray-core assure
le plan de données.

---

## Sommaire

- [1. Aperçu des fonctionnalités](#1-aperçu-des-fonctionnalités)
- [2. Plateformes prises en charge et téléchargements](#2-plateformes-prises-en-charge-et-téléchargements)
- [3. Installation en une commande (Linux)](#3-installation-en-une-commande-linux)
- [4. Commandes du script de gestion](#4-commandes-du-script-de-gestion)
- [5. Déploiement manuel](#5-déploiement-manuel)
- [6. Référence de configuration](#6-référence-de-configuration)
- [7. Architecture et flux de données](#7-architecture-et-flux-de-données)
- [8. Différences avec la version Go en amont et limites connues](#8-différences-avec-la-version-go-en-amont-et-limites-connues)
- [9. Compilation depuis les sources](#9-compilation-depuis-les-sources)
- [10. Tests](#10-tests)
- [11. Structure du projet](#11-structure-du-projet)
- [12. FAQ](#12-faq)
- [13. Licence et remerciements](#13-licence-et-remerciements)

---

## 1. Aperçu des fonctionnalités

| Catégorie | Capacité |
| --- | --- |
| Types de panneaux | SSpanel, NewV2board / V2board / Xboard, PMpanel, Proxypanel, V2RaySocks, GoV2Panel, BunPanel |
| Protocoles de nœud | VMess, VLESS (y compris le flow `xtls-rprx-vision`), Trojan, Shadowsocks (y compris le multi-utilisateur 2022), Shadowsocks-Plugin (double inbound), dokodemo-door |
| Transports | tcp, ws/websocket, http/h2, grpc, quic, httpupgrade, splithttp, mkcp / domainsocket (transmis tel quel) |
| Sécurité | TLS (fichiers de certificat / ACME), REALITY (config locale ou fournie par le panneau), `rejectUnknownSni`, fallback (VLESS/Trojan), ProxyProtocol, sniffing |
| Certificats | `none` / `file` / `http` (HTTP-01) / `dns` (DNS-01 : Cloudflare, Alibaba Cloud alidns, hook exec externe) ; renouvellement automatique à 30 jours |
| Gestion des utilisateurs | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`, ajout/retrait incrémental |
| Comptage du trafic | Lecture via gRPC `StatsService.GetStats`, remise à zéro (`reset=true`) après une remontée réussie |
| Appareils en ligne | Comptage à fenêtre glissante alimenté par le journal d'accès + limitation locale / globale (Redis) du nombre d'appareils |
| Limitation de débit | min(débit du nœud, débit de l'utilisateur) ; jeton de seau (token bucket) ; automate de limitation automatique (WarnTimes / LimitSpeed / LimitDuration) |
| Règles d'audit | Règles du panneau + `rulelist` locale ; correspondance des destinations dans le journal d'accès ; remontée via `ReportIllegal` |
| Rechargement à chaud | Sondage mtime toutes les 1 s + debounce de 3 s, arrêt de l'ancienne instance puis redémarrage |
| Ligne de commande | `xrayr [-c config] [--xray bin]`, `xrayr version`, `xrayr x25519 [-i key]` |
| Script d'exploitation | Installation / mise à jour / désinstallation / démarrage-arrêt / état / journaux / démarrage automatique / version / auto-mise à jour du script en une commande (systemd, repli sur SysV init) |

---

## 2. Plateformes prises en charge et téléchargements

Les binaires précompilés sont publiés sur la page [Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
(et non sur GitHub Packages) :

| Plateforme | Architecture | Fichier |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

Pousser un tag `v*` déclenche [`.github/workflows/release.yml`](../../.github/workflows/release.yml), qui compile et
publie les fichiers ci-dessus sur les runners natifs de chaque plateforme.

> XrayR-rs n'embarque pas xray-core. Le script d'installation Linux télécharge et installe xray-core automatiquement ;
> sous Windows / macOS, téléchargez vous-même [Xray-core](https://github.com/XTLS/Xray-core/releases) v1.8.20 ou
> ultérieur et indiquez son chemin avec `--xray`.

---

## 3. Installation en une commande (Linux)

Destinée aux hôtes Linux (systemd, repli sur SysV init). **Ne convient pas à Docker** :

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

Ou avec wget :

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

Vous arrivez dans le menu de gestion ; choisir `1. 安装 XrayR` (installer) effectue automatiquement :

1. téléchargement et installation de `xrayr` (binaire précompilé de la Release GitHub en priorité, sinon compilation
   depuis les sources) ;
2. installation de xray-core dans `/usr/local/bin/xray` ;
3. écriture de la configuration par défaut dans `/etc/XrayR/` (les fichiers existants ne sont jamais écrasés) ;
4. enregistrement et démarrage du service `xrayr` (unité systemd ou `/etc/init.d/xrayr`) et activation au démarrage ;
5. enregistrement du script de maintenance dans `/usr/local/XrayR/install.sh` et création de la commande
   `/usr/local/bin/xrayr` (taper ensuite `xrayr` ouvre le menu).

Avant l'installation, le script affiche les noyaux disponibles : `1) Xray-core` (par défaut, complet) ou `2) X-Rust` (noyau Rust optionnel, [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) ≥ 0.1.1 ; même API gRPC, statistiques de trafic et journal d'accès que Xray-core). En mode non interactif utilisez `--kernel xrust` ou `KERNEL=xrust` ; le changement se fait ensuite par le menu `11. Changer de noyau` ou `xrayr switch-kernel`.

Menu (la sortie du script est en chinois) :

```
XrayR 后端管理脚本，不适用于docker
--- https://github.com/kaydencevioletvz39-cmd/xrayr-rs ---
  0. 修改配置
————————————————
  1. 安装 XrayR
  2. 更新 XrayR
  3. 卸载 XrayR
————————————————
  4. 启动 XrayR
  5. 停止 XrayR
  6. 重启 XrayR
  7. 查看 XrayR 状态
  8. 查看 XrayR 日志
————————————————
  9. 设置 XrayR 开机自启
 10. 取消 XrayR 开机自启
————————————————
 12. 查看 XrayR 版本
 13. 升级维护脚本

XrayR状态: 已运行
是否开机自启: 是

请输入选择 [0-13]:
```

Emplacements installés :

| Élément | Chemin |
| --- | --- |
| Programme | `/usr/local/XrayR/xrayr` |
| Configuration | `/etc/XrayR/config.yml` |
| xray-core | `/usr/local/bin/xray` |
| Nom du service | `xrayr` |
| Script de maintenance | `/usr/local/XrayR/install.sh` |
| Entrée de commande | `/usr/local/bin/xrayr` (taper `xrayr` pour ouvrir le menu de gestion) |

Après l'installation, éditez `/etc/XrayR/config.yml` et renseignez au minimum `ApiHost` / `ApiKey` / `NodeID` /
`NodeType` dans `Nodes[].ApiConfig`. Une fois enregistré, XrayR se recharge à chaud automatiquement (environ
3 secondes) ; un redémarrage fonctionne aussi.

Une fois l'installation terminée, tapez `xrayr` puis Entrée pour rouvrir le menu de gestion (le script d'installation
crée l'entrée `/usr/local/bin/xrayr`) :

```bash
xrayr                 # ouvrir le menu de gestion
xrayr status          # équivalent à bash install.sh status
xrayr restart         # équivalent à bash install.sh restart
xrayr version         # afficher la version
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray   # lancer le vrai binaire au premier plan
xrayr x25519          # générer une paire de clés REALITY (transmis au vrai binaire)
```

Règles de redirection de l'entrée : aucun argument → menu de gestion ; `-c` / `--config` / `x25519` / `-V` /
`--version` → le vrai binaire `/usr/local/XrayR/xrayr` ; tout autre argument → sous-commande du script de gestion.
La désinstallation supprime aussi cette entrée (uniquement si elle a été générée par ce script).

---

## 4. Commandes du script de gestion

Après l'installation, `xrayr <commande>` remplace `bash install.sh <commande>` (équivalent à
`bash /usr/local/XrayR/install.sh <commande>`) :

```bash
xrayr                             # menu interactif (équivalent à bash install.sh)
xrayr config                      # modifier la configuration (/etc/XrayR/config.yml)
xrayr install                     # installer
xrayr update                      # mettre à jour le binaire xrayr (configuration conservée)
xrayr uninstall                   # désinstaller (conserve /etc/XrayR par défaut ; --purge le supprime aussi)
xrayr start|stop|restart
xrayr status
xrayr log                         # suivre les journaux (journalctl sous systemd, sinon tail /var/log/xrayr.log)
xrayr enable|disable              # activer / désactiver le démarrage automatique
xrayr version
xrayr upgrade-script              # mettre à jour le script de maintenance depuis la branche main (et rafraîchir l'entrée xrayr)
xrayr switch-kernel               # changer de noyau (Xray-core / X-Rust)
```

Variables d'environnement facultatives :

| Variable | Description |
| --- | --- |
| `XRAYR_BIN` | Chemin d'un binaire xrayr local (équivalent à `--local <path>`) |
| `XRAY_BIN` | Chemin de xray-core (par défaut `/usr/local/bin/xray`) |
| `XRAY_VERSION` | Version de xray-core (par défaut `1.8.20`) |
| `XRAYR_ASSET` | Remplacer le suffixe du fichier Release (par défaut selon l'architecture : `amd64` / `arm64` / `armv7`) |

Ordre de résolution du binaire : `XRAYR_BIN` → `target/release/xrayr` dans le dépôt → fichier Release
`xrayr-linux-{amd64,arm64,armv7}` → compilation depuis les sources (installe automatiquement la chaîne d'outils Rust).

---

## 5. Déploiement manuel

### 5.1 Préparer xray-core

Il faut un exécutable `xray` (sous Windows : `xray.exe`) de **Xray-core v1.8.20 ou ultérieur** :

- présent dans le `PATH` ; ou
- indiqué via `--xray /path/to/xray` ; ou
- pointé par la variable d'environnement `XRAY_BIN=/path/to/xray`.

[X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) est également utilisable : `--xray /usr/local/bin/x-rust` ou `XRAY_BIN=/usr/local/bin/x-rust` (détecté par le nom du binaire ; `XRAYR_KERNEL=xray|xrust` force le choix). X-Rust ≥ 0.1.1 fournit aussi l'API gRPC, les statistiques et un journal d'accès au format Xray : la configuration garde `api`/`stats`/`policy`/`log.access`/`log.error`, les utilisateurs sont ajoutés/supprimés par gRPC et le trafic est lu par utilisateur. La liste initiale reste écrite dans `config.json` car X-Rust exige au moins un client par inbound au démarrage. PROXY protocol, obfuscation d'en-tête HTTP sur TCP, `xver` de REALITY, Shadowsocks-Plugin et le multi-utilisateur Shadowsocks non AEAD/SS2022 sont refusés à la génération ; le routage ne conserve que les règles domain/ip/port/network/inboundTag et `sniffing` est omis.

### 5.2 Configuration

```bash
cp config/config.yml.example config/config.yml
# ajustez ApiHost / ApiKey / NodeID / NodeType / ControllerConfig selon vos besoins
```

`config.yml` est entièrement compatible avec XrayR 0.9.4 en amont (clés insensibles à la casse, conversion faible
des scalaires). Voir l'exemple [`config/config.yml.example`](../../config/config.yml.example).

### 5.3 Exécution

```bash
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

Au démarrage, les éléments suivants sont générés / utilisés **dans le répertoire du fichier de configuration** :

| Fichier | Description |
| --- | --- |
| `config.json` | Configuration complète de xray-core générée à partir des informations du nœud (réécrite à chaque changement de nœud) |
| `access.log` | Journal d'accès par défaut lorsque `Log.AccessPath` est vide (les IP en ligne / l'audit en dépendent) |
| `cert/` | Compte ACME et certificats (`cert/accounts/*.json`, `cert/certificates/<domain>.crt/.key`) |

Variables d'environnement courantes :

| Variable | Rôle |
| --- | --- |
| `XRAY_BIN` | Chemin du binaire xray (`--xray` est prioritaire) |
| `RUST_LOG` | Filtre de journalisation (suit `Log.Level` s'il n'est pas défini : debug / info / warning / error) |
| `ACME_DIRECTORY_URL` | Remplacer l'URL du répertoire ACME (Let's Encrypt production par défaut ; peut pointer vers staging) |
| `ACME_HTTP_BIND` | Adresse d'écoute du défi HTTP-01, par défaut `0.0.0.0:80` |
| `DNS_HOOK` | Commande exécutée pour `Provider: exec` : `<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | Définis automatiquement sur le répertoire de configuration et transmis au processus xray enfant |

### 5.4 Ligne de commande

```bash
xrayr version                    # affiche : XrayR 0.9.5 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # générer une paire de clés REALITY
xrayr x25519 -i <clé privée base64url>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray
```

### 5.5 Docker

Le dépôt fournit un [`Dockerfile`](../../Dockerfile) (deux étapes : compilation `rust:1.83-bookworm` → exécution
`debian:bookworm-slim`, télécharge automatiquement xray-core 1.8.20, point d'entrée
`xrayr -c /etc/XrayR/config.yml`). Le script de gestion `install.sh` cible l'hôte et n'est pas prévu pour Docker.

### 5.6 Xboard

[Xboard](https://github.com/cedar2025/Xboard) réutilise les points d'entrée `UniProxy` de V2board
(`/api/v1/server/UniProxy/config`, `/user`, `/push`). Mettez `PanelType` à `Xboard` ou `V2board` — les deux
utilisent le même client :

```yaml
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "https://votre-domaine-du-panneau"
      ApiKey: "Xboard admin → Paramètres système → Server token"   # admin_setting('server_token')
      NodeID: 12            # ID du nœud Xboard (le code du nœud fonctionne aussi)
      NodeType: Vless       # Vmess / Vless / Trojan / Shadowsocks
      EnableVless: false    # inutile avec NodeType: Vless ; NodeType: V2ray + EnableVless: true fonctionne aussi
      VlessFlow: "xtls-rprx-vision"
```

Comportements des champs Xboard déjà pris en charge :

- les objets non définis dans la configuration du nœud arrivent en `null` ou `[]` (par ex. `networkSettings`,
  `tls_settings`, `routes`) et sont traités comme des valeurs nulles ;
- un `network` à `null` est traité comme `tcp` ; `network: xhttp` est converti en `splithttp` de xray-core 1.8.x ;
- les deux orthographes des paramètres de transport sont lues : `networkSettings` (camelCase, utilisé par Xboard
  pour tous les protocoles) et `network_settings` (snake_case, V2board ≥ 1.7 pour VLESS) ; `serviceName` /
  `service_name` sont des alias ;
- `networkSettings.host` remplace `headers.Host` pour ws / httpupgrade / splithttp, et h2 utilise directement
  `path` + `host` ;
- `networkSettings.acceptProxyProtocol` active le PROXY protocol par nœud (combiné en OR avec
  `ControllerConfig.EnableProxyProtocol`) ;
- `tls_settings` contient directement les paramètres REALITY (`server_name` / `server_port` / `private_key` /
  `short_id`, sans `dest` ni `xver`) ; un `server_port` vide retombe sur `443` ;
- `users[].device_limit` : la limite par utilisateur du panneau est utilisée lorsque `ApiConfig.DeviceLimit` vaut 0 ;
  une valeur locale non nulle est prioritaire ;
- `routes[].match` (tableau) alimente les règles d'audit `block` et les routes `dns` ; `action_value` peut être vide.

Non pris en charge pour l'instant (comme dans la version Go ; aucun de ces points n'empêche le démarrage des nœuds
VMess/VLESS/Trojan/Shadowsocks) :

- les types de nœud Xboard Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive ;
- `multiplex`, `utls`, `ech`, `custom_outbounds`, `custom_routes`, `cert_config` au niveau du nœud (utilisez le
  `CertConfig` local pour les certificats) ;
- `plugin` / `plugin_opts` SIP003 de Shadowsocks (Xboard n'envoie plus `obfs` / `obfs_settings`) ;
- les remontées `alivelist` / `alive` / `status` (l'état en ligne du nœud reste rafraîchi par `touchNode` à chaque
  requête `/user` ; le nombre d'appareils provient du journal d'accès local).

---

## 6. Référence de configuration

La référence complète des champs se trouve dans [`config/config.yml.example`](../../config/config.yml.example) et `src/config.rs`. Champs de
haut niveau courants :

| Champ | Type | Défaut | Description |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | Niveau de journalisation xray : `none/error/warning/info/debug` |
| `Log.AccessPath` | string | vide | Chemin du journal d'accès ; `<répertoire de config>/access.log` s'il est vide |
| `Log.ErrorPath` | string | vide | Chemin du journal d'erreurs xray (stdout s'il est vide) |
| `DnsConfigPath` | string | vide | JSON DNS personnalisé (par ex. `dns.json`) |
| `RouteConfigPath` | string | vide | JSON de routage personnalisé (par ex. `route.json`) |
| `InboundConfigPath` | string | vide | Tableau JSON d'inbounds personnalisés (par ex. `custom_inbound.json`) |
| `OutboundConfigPath` | string | vide | Tableau JSON d'outbounds personnalisés (par ex. `custom_outbound.json`) |
| `ConnectionConfig.*` | number | 4/30/2/4/64 | Écrit dans `policy.levels."0"` de xray |
| `Nodes[]` | list | — | Liste des nœuds |

Champs `Nodes[]` courants :

| Champ | Description |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `Xboard` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | URL du panneau, clé, ID du nœud, type de nœud (`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`) |
| `ApiConfig.Timeout` | Délai d'expiration des requêtes en secondes (0 → 5 s), 3 tentatives |
| `ApiConfig.EnableVless` / `VlessFlow` | Activer VLESS et son flow (par ex. `xtls-rprx-vision`) |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | Limite de débit locale (Mbps) / limite locale d'appareils ; > 0 écrase le panneau |
| `ApiConfig.RuleListPath` | Fichier local de règles d'audit (une regex par ligne, id=-1) |
| `ControllerConfig.ListenIP` / `SendIP` | IP d'écoute de l'inbound / `sendThrough` de l'outbound (par défaut `0.0.0.0`) |
| `ControllerConfig.UpdatePeriodic` | Période de surveillance en secondes, par défaut 60 |
| `ControllerConfig.CertConfig` | Mode de certificat et fournisseur DNS-01 (`CertMode` / `CertDomain` / `Provider` / `DNSEnv`, etc.) |

---

## 7. Architecture et flux de données

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
  API HTTP du panneau ◄─►│ api/  7 clients de panneaux (ETag/304, tentatives, remontée règles/trafic/en ligne/illégal) │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  tâches périodiques par nœud :                     │
                    │   node_monitor (synchro nœud/utilisateurs)  user_monitor (état/trafic/en ligne/illégal) │
                    │   cert_monitor (renouvellement ACME)                                 │
                    │ runtime/App  orchestration, génération de config, rechargement, redémarrage xray │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    └───────┬───────────────────────────────▲────────────────────────────┘
                            │ écrit config.json, lance       │ gRPC 127.0.0.1:<api_port>
                            │ `xray run -c config.json`      │ HandlerService.AlterInbound(Add/RemoveUser)
                            ▼                               │ StatsService.GetStats / LoggerService
                    ┌───────────────┐                       │
                    │  xray-core    │───────────────────────┘
                    │ (processus ext.)│
                    └───────┬───────┘
                            │ écrit access.log
                            ▼
              common/accesslog  tail + analyse (src_ip / dest / inbound / email)
                            │ diffusion
              ┌─────────────┴──────────────┐
              ▼                            ▼
        limiter IP en ligne/limite appareils   rule correspondance des règles d'audit
              │                            │
              └──── résultats agrégés et remontés par controller.user_monitor ────┘
```

- **Génération de configuration** : au démarrage, `Log`, `api` (`HandlerService`/`StatsService`/`LoggerService`),
  `stats`, `policy`, `dns`, `inbounds`, `outbounds`, `routing` sont fusionnés dans `config.json`, puis
  `xray run -c config.json` démarre xray. Le tag d'inbound correspond au `buildNodeTag()` Go :
  `{NodeType}_{ListenIP}_{Port}`.
- **Gestion dynamique des utilisateurs** : ajout/retrait via `AlterInbound` + `AddUserOperation` /
  `RemoveUserOperation` ; l'email utilisateur est toujours `{inboundTag}|{email}|{uid}` et les compteurs de trafic
  s'appellent `user>>>{email}>>>traffic>>>uplink|downlink`.
- **Journal d'accès** : toujours généré ; `common/accesslog.rs` le lit depuis la fin (sondage 200 ms, gère troncature
  et rotation), analyse les lignes `accepted` pour en extraire `src_ip`, `tcp|udp:host:port`, tag inbound/outbound
  et `email`, puis les diffuse au limiter et au gestionnaire de règles.
- **Correspondance des modules** : `api/*` ↔ 7 clients de panneaux, `panel/panel.go` ↔ `src/runtime.rs`,
  `common/limiter` ↔ `src/common/limiter.rs` + `redis_mini.rs`, `common/mylego` ↔ `src/cert/*`, `app/mydispatcher`
  est remplacé par `src/common/accesslog.rs` + limiter/rule.

---

## 8. Différences avec la version Go en amont et limites connues

| Élément | Version Go | Version Rust |
| --- | --- | --- |
| xray-core | embarqué (avec mydispatcher personnalisé) | processus `xray` externe + gRPC local |
| Changement de configuration du nœud | ajout/retrait d'inbounds à chaud dans le processus | reconstruction de `config.json` et redémarrage de xray, réenregistrement de tous les utilisateurs (les connexions existantes sont coupées une fois) |
| Limitation par utilisateur / rejet au-delà des appareils / blocage par règle sur le plan de données | appliqué directement dans le dispatcher | décision et comptabilité complètes côté plan de contrôle, **le plan de données ne coupe ni ne bloque rien** (utilisez `tc`/`nftables` ou une prise en charge côté panneau) |
| Certificat TLS-ALPN-01 (`CertMode: tls`) | pris en charge par lego | non implémenté, renvoie une erreur explicite — utilisez `http`/`dns`/`file` |
| Fournisseurs DNS-01 | tous les fournisseurs lego | `cloudflare`, `alidns`/`aliyun`, `exec`/`manual` (`DNS_HOOK`) |
| Sémantique des IP en ligne | réinitialisée après chaque remontée | fenêtre glissante (`2×UpdatePeriodic`, au moins 60 s) |
| Frontière de la limite globale d'appareils | autorise deviceLimit+1 IP | rejette une nouvelle IP dès que `len(ipMap) >= deviceLimit` (frontière corrigée) |
| Dépendances | Go modules | certaines crates verrouillées à des versions exactes pour compiler sans compilateur C (voir `Cargo.toml`) |
| Objets du panneau envoyés en `null` / `[]` (Xboard, panneaux PHP) | `encoding/json` les ignore silencieusement | désérialisés en valeurs nulles ; plus d'échec de démarrage sur `invalid type: null` |
| Orthographe des clés de transport VLESS | uniquement `network_settings` avec `EnableVless` | l'orthographe qui contient des données est retenue, donc le `networkSettings` de Xboard fonctionne |
| `device_limit` par utilisateur du panneau (Xboard) | inutilisé (TODO) | effectif lorsque `ApiConfig.DeviceLimit` vaut 0 |
| Noyau optionnel X-Rust | non pris en charge | sélection via `--xray .../x-rust` ou `--kernel xrust` (X-Rust ≥ 0.1.1 requis) : VMess, VLESS (avec Vision/REALITY), Trojan, Shadowsocks (SS2022 inclus) sur tcp/ws/httpupgrade/grpc/h2/xhttp/mkcp/quic + TLS/REALITY ; API gRPC, statistiques et journal d'accès comme Xray-core ; utilisateurs initiaux écrits dans `config.json` ; toujours pas de sniffing, routage geosite/geoip, PROXY protocol, obfuscation d'en-tête TCP, SS-Plugin ni SS multi-utilisateur non AEAD |

---

## 9. Compilation depuis les sources

Prérequis : Rust stable (edition 2021, 1.80+ recommandé).

```bash
cd xrayr-rs
cargo build --release
# produit : target/release/xrayr (xrayr.exe sous Windows)
```

Remarques :

- Le client HTTP utilise `reqwest` + `native-tls` (schannel sous Windows, aucun compilateur C requis ; la compilation
  Linux nécessite `pkg-config` et `libssl-dev` ; macOS utilise le framework Security).
- `Cargo.toml` verrouille les versions exactes de `tokio`, `reqwest`, `clap`, `native-tls`, etc. pour éviter la
  dépendance `raw-dylib` de `windows-sys >= 0.60` / `windows-link` envers les outils MinGW ; avec ces verrous,
  `cargo build` fonctionne sur la chaîne d'outils Windows GNU sans compilateur C.
- ACME, x25519, la signature P-256 et la génération de CSR sont entièrement en Rust (`p256`, `x25519-dalek`,
  `sha2`, `hmac`, `x509-parser`).
- Les fichiers multi-plateformes sont compilés avec `--locked` ; le fichier de verrouillage est
  [`Cargo.lock`](../../Cargo.lock).

---

## 10. Tests

```bash
# Tests unitaires (configuration, 7 analyseurs de panneaux, construction des inbounds/outbounds/utilisateurs,
# génération de la config xray, analyse du journal d'accès, limiter, règles, CSR/DER, helpers ACME, ...)
cargo test

# Tests aller-retour du client gRPC (serveur gRPC factice h2 intégré, valide les trames AlterInbound/GetStats/RestartLogger)
cargo test --test grpc_roundtrip

# Test de fumée de bout en bout : panneau SSpanel simulé + fake-xray (implémente l'API gRPC et écrit le journal d'accès) + App réelle
cargo test --features test-utils --test runtime_smoke -- --nocapture
```

`fake-xray` (`src/bin/fake_xray.rs`) n'est compilé que sous la feature `test-utils` et n'entre jamais dans le binaire
de release. Résultat actuel : **62 tests unitaires + 2 tests d'intégration gRPC + 1 test de fumée de bout en bout,
tous verts**.
Le test de bout en bout couvre : récupération nœud/utilisateurs → génération de `config.json` → démarrage de xray →
`AddUser` gRPC → lecture/remontée/remise à zéro du trafic → analyse du journal d'accès → remontée des IP en ligne →
remontée des correspondances de règles d'audit.

---

## 11. Structure du projet

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── LICENSE                     # MPL-2.0
├── README.md                   # chinois simplifié
├── docs/readme/                # README.en.md / README.fr.md / README.it.md / README.de.md / README.es.md
├── install.sh                  # script de gestion Linux
├── .github/workflows/release.yml
├── config/                     # configuration d'exemple (identique à release/config en amont, avec geoip.dat/geosite.dat)
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI, journalisation, boucle de rechargement à chaud
│   ├── lib.rs
│   ├── config.rs               # modèle de configuration, analyse insensible à la casse, valeurs par défaut
│   ├── runtime.rs              # App : orchestration, cycle de vie de xray, diffusion des événements d'accès, rechargement
│   ├── api/                    # clients d'API de panneaux (7 implémentations + mod.rs)
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / gestion du processus
│   ├── service/controller.rs   # surveillance et remontée nœud/utilisateurs/certificats
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod (CertManager)
└── tests/
    ├── grpc_roundtrip.rs
    └── runtime_smoke.rs
```

---

## 12. FAQ

**Q : Pourquoi faut-il fournir xray-core séparément ?**
R : La version Rust repose sur une architecture à cœur externe et n'embarque pas xray-core. Le script d'installation
Linux en une commande le télécharge automatiquement ; sur les autres plateformes, fournissez `xray` v1.8.20 ou
ultérieur et indiquez-le via `--xray` ou `XRAY_BIN`.

**Q : J'ai configuré des limites de débit / d'appareils / des règles d'audit, pourquoi ne s'appliquent-elles pas sur
le plan de données ?**
R : xray-core standard ne prend pas en charge le dispatcher personnalisé de la version Go (limitation par utilisateur
et rejet au niveau des connexions). La version Rust décide, compte et remonte entièrement côté plan de contrôle,
mais ne jette aucun paquet et ne coupe aucune connexion. Pour une application réelle, traitez les IP sources avec
`tc`/`nftables` sur le serveur, ou comptez sur le panneau pour déconnecter l'utilisateur.

**Q : Les connexions sont-elles coupées lors d'un changement d'informations de nœud ?**
R : Oui, brièvement. Lors d'un changement de nœud, la version Rust reconstruit `config.json`, redémarre xray puis
réenregistre tous les utilisateurs du nœud. C'est la principale différence avec le basculement à chaud en processus
de la version Go.

**Q : `install.sh` peut-il s'utiliser dans Docker ?**
R : Non. Le script cible l'hôte (systemd / SysV init). Pour les conteneurs, utilisez le `Dockerfile` ou écrivez votre
propre orchestration.

**Q : Pourquoi n'y a-t-il pas de page Packages pour la release ?**
R : Ce projet publie des binaires dans Releases, et non dans GitHub Packages (images de conteneurs / registres de
paquets).

**Q : Pourquoi `CertMode: tls` (TLS-ALPN-01) renvoie-t-il une erreur ?**
R : TLS-ALPN-01 n'est pas implémenté avec les dépendances Rust pures ; utilisez plutôt le mode `http`, `dns` ou
`file`.

---

## 13. Licence et remerciements

- Publié sous la [Mozilla Public License 2.0](../../LICENSE).
- Conception, structure de configuration et comportement inspirés de [XrayR](https://git.ftpd.top/subgate/XrayR)
  (Go, 0.9.4).
- Le plan de données s'appuie sur [Xray-core](https://github.com/XTLS/Xray-core) (v1.8.20 ou ultérieur).
