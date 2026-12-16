# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](../../LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](../../README.md) | [English](README.en.md) | [Français](README.fr.md) | [Italiano](README.it.md) | [Deutsch](README.de.md) | [Español](README.es.md)

**Framework di gestione backend Xray-core multi-pannello · Riscrittura in Rust · Versione 0.9.5**

XrayR-rs è una riscrittura in Rust di [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR) (Go). Mantiene la stessa
struttura di `config.yml`, gli stessi 7 protocolli API dei pannelli (il protocollo V2board è compatibile anche con
Xboard), le stesse regole per i tag degli inbound e la stessa struttura delle directory dei certificati dell'upstream,
ma sostituisce l'xray-core un tempo incorporato con un'architettura **processo `xray` esterno + controllo gRPC
locale**: il processo Rust gestisce il piano di controllo (API del pannello, generazione della configurazione,
certificati, sincronizzazione degli utenti, conteggio e invio del traffico, dispositivi online, regole di audit),
mentre xray-core gestisce il piano dati.

---

## Indice

- [1. Panoramica delle funzionalità](#1-panoramica-delle-funzionalità)
- [2. Piattaforme supportate e download](#2-piattaforme-supportate-e-download)
- [3. Installazione con un solo comando (Linux)](#3-installazione-con-un-solo-comando-linux)
- [4. Comandi dello script di gestione](#4-comandi-dello-script-di-gestione)
- [5. Distribuzione manuale](#5-distribuzione-manuale)
- [6. Riferimento alla configurazione](#6-riferimento-alla-configurazione)
- [7. Architettura e flusso dei dati](#7-architettura-e-flusso-dei-dati)
- [8. Differenze rispetto alla versione Go upstream e limiti noti](#8-differenze-rispetto-alla-versione-go-upstream-e-limiti-noti)
- [9. Compilazione dai sorgenti](#9-compilazione-dai-sorgenti)
- [10. Test](#10-test)
- [11. Struttura del progetto](#11-struttura-del-progetto)
- [12. FAQ](#12-faq)
- [13. Licenza e ringraziamenti](#13-licenza-e-ringraziamenti)

---

## 1. Panoramica delle funzionalità

| Categoria | Capacità |
| --- | --- |
| Tipi di pannello | SSpanel, NewV2board / V2board / Xboard, PMpanel, Proxypanel, V2RaySocks, GoV2Panel, BunPanel |
| Protocolli dei nodi | VMess, VLESS (incluso il flow `xtls-rprx-vision`), Trojan, Shadowsocks (incluso il multi-utente 2022), Shadowsocks-Plugin (doppio inbound), dokodemo-door |
| Trasporti | tcp, ws/websocket, http/h2, grpc, quic, httpupgrade, splithttp, mkcp / domainsocket (inoltrati così come sono) |
| Sicurezza | TLS (file di certificato / ACME), REALITY (config locale o fornita dal pannello), `rejectUnknownSni`, fallback (VLESS/Trojan), ProxyProtocol, sniffing |
| Certificati | `none` / `file` / `http` (HTTP-01) / `dns` (DNS-01: Cloudflare, Alibaba Cloud alidns, hook exec esterno); rinnovo automatico a 30 giorni |
| Gestione utenti | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`, aggiunta/rimozione incrementale |
| Conteggio del traffico | Lettura tramite gRPC `StatsService.GetStats`, azzeramento (`reset=true`) dopo un invio riuscito |
| Dispositivi online | Conteggio a finestra scorrevole alimentato dal log degli accessi + limite locale / globale (Redis) dei dispositivi |
| Limitazione della velocità | min(velocità del nodo, velocità dell'utente); token bucket; macchina a stati di limitazione automatica (WarnTimes / LimitSpeed / LimitDuration) |
| Regole di audit | Regole del pannello + `rulelist` locale; corrispondenza delle destinazioni nel log degli accessi; invio tramite `ReportIllegal` |
| Ricarica a caldo | Polling mtime ogni 1 s + debounce di 3 s, arresto della vecchia istanza e riavvio |
| Riga di comando | `xrayr [-c config] [--xray bin]`, `xrayr version`, `xrayr x25519 [-i key]` |
| Script operativo | Installazione / aggiornamento / disinstallazione / avvio-arresto / stato / log / avvio automatico / versione / auto-aggiornamento dello script con un comando (systemd, ripiego su SysV init) |

---

## 2. Piattaforme supportate e download

I binari precompilati sono pubblicati nella pagina [Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
(non su GitHub Packages):

| Piattaforma | Architettura | File |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

Il push di un tag `v*` attiva [`.github/workflows/release.yml`](../../.github/workflows/release.yml), che compila e pubblica
i file sopra sui runner nativi di ciascuna piattaforma.

> XrayR-rs non incorpora xray-core. Lo script di installazione Linux scarica e installa xray-core automaticamente;
> su Windows / macOS scarica tu stesso [Xray-core](https://github.com/XTLS/Xray-core/releases) v1.8.20 o successivo e
> indicalo con `--xray`.

---

## 3. Installazione con un solo comando (Linux)

Pensata per host Linux (systemd, con ripiego su SysV init). **Non adatta a Docker**:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

Oppure con wget:

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

Si entra nel menu di gestione; scegliendo `1. 安装 XrayR` (installa) vengono eseguite automaticamente queste operazioni:

1. download e installazione di `xrayr` (preferisce il binario precompilato della Release GitHub, in caso di errore
   compila dai sorgenti);
2. installazione di xray-core in `/usr/local/bin/xray`;
3. scrittura della configurazione predefinita in `/etc/XrayR/` (i file esistenti non vengono mai sovrascritti);
4. registrazione e avvio del servizio `xrayr` (unità systemd o `/etc/init.d/xrayr`) e attivazione all'avvio;
5. salvataggio dello script di manutenzione in `/usr/local/XrayR/install.sh` e creazione del comando
   `/usr/local/bin/xrayr` (digitando poi `xrayr` si apre il menu).

Prima dell'installazione lo script mostra i kernel disponibili: `1) Xray-core` (predefinito, completo) oppure `2) X-Rust` (kernel Rust opzionale, [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) ≥ 0.1.1; stessa API gRPC, statistiche del traffico e access log di Xray-core). In modalità non interattiva usa `--kernel xrust` o `KERNEL=xrust`; si cambia poi dal menu `11. Cambia kernel` o con `xrayr switch-kernel`.

Menu (l'output dello script è in cinese):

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

Percorsi installati:

| Voce | Percorso |
| --- | --- |
| Programma | `/usr/local/XrayR/xrayr` |
| Configurazione | `/etc/XrayR/config.yml` |
| xray-core | `/usr/local/bin/xray` |
| Nome del servizio | `xrayr` |
| Script di manutenzione | `/usr/local/XrayR/install.sh` |
| Comando di ingresso | `/usr/local/bin/xrayr` (digita `xrayr` per aprire il menu di gestione) |

Dopo l'installazione modifica `/etc/XrayR/config.yml` e compila almeno `ApiHost` / `ApiKey` / `NodeID` / `NodeType`
di `Nodes[].ApiConfig`. Una volta salvato, XrayR ricarica a caldo automaticamente (circa 3 secondi); anche un riavvio
funziona.

Terminata l'installazione, digita `xrayr` e premi Invio per riaprire il menu di gestione (lo script di installazione
crea il comando `/usr/local/bin/xrayr`):

```bash
xrayr                 # apri il menu di gestione
xrayr status          # equivale a bash install.sh status
xrayr restart         # equivale a bash install.sh restart
xrayr version         # mostra la versione
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray   # avvia il vero binario in primo piano
xrayr x25519          # genera una coppia di chiavi REALITY (passata al vero binario)
```

Regole di inoltro del comando: nessun argomento → menu di gestione; `-c` / `--config` / `x25519` / `-V` /
`--version` → il vero binario `/usr/local/XrayR/xrayr`; qualsiasi altro argomento → sottocomando dello script di
gestione. La disinstallazione rimuove anche questo comando (solo se generato da questo script).

---

## 4. Comandi dello script di gestione

Dopo l'installazione, `xrayr <comando>` sostituisce `bash install.sh <comando>` (equivalente a
`bash /usr/local/XrayR/install.sh <comando>`):

```bash
xrayr                             # menu interattivo (equivale a bash install.sh)
xrayr config                      # modifica la configurazione (/etc/XrayR/config.yml)
xrayr install                     # installa
xrayr update                      # aggiorna il binario xrayr (configurazione conservata)
xrayr uninstall                   # disinstalla (conserva /etc/XrayR per impostazione predefinita; --purge lo elimina)
xrayr start|stop|restart
xrayr status
xrayr log                         # segui i log (journalctl su systemd, altrimenti tail /var/log/xrayr.log)
xrayr enable|disable              # attiva / disattiva l'avvio automatico
xrayr version
xrayr upgrade-script              # aggiorna lo script di manutenzione dal branch main (e aggiorna il comando xrayr)
xrayr switch-kernel               # cambia il kernel (Xray-core / X-Rust)
```

Variabili d'ambiente opzionali:

| Variabile | Descrizione |
| --- | --- |
| `XRAYR_BIN` | Percorso di un binario xrayr locale (equivale a `--local <path>`) |
| `XRAY_BIN` | Percorso di xray-core (predefinito `/usr/local/bin/xray`) |
| `XRAY_VERSION` | Versione di xray-core (predefinita `1.8.20`) |
| `XRAYR_ASSET` | Sostituisce il suffisso del file Release (predefinito in base all'architettura: `amd64` / `arm64` / `armv7`) |

Ordine di risoluzione del binario: `XRAYR_BIN` → `target/release/xrayr` nel repository → file Release
`xrayr-linux-{amd64,arm64,armv7}` → compilazione dai sorgenti (installa automaticamente la toolchain Rust).

---

## 5. Distribuzione manuale

### 5.1 Preparare xray-core

Serve un eseguibile `xray` (su Windows `xray.exe`) di **Xray-core v1.8.20 o successivo**:

- presente nel `PATH`; oppure
- indicato con `--xray /path/to/xray`; oppure
- puntato dalla variabile d'ambiente `XRAY_BIN=/path/to/xray`.

È possibile usare anche [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust): `--xray /usr/local/bin/x-rust` o `XRAY_BIN=/usr/local/bin/x-rust` (rilevato dal nome del binario; `XRAYR_KERNEL=xray|xrust` forza la scelta). X-Rust ≥ 0.1.1 espone anche API gRPC, statistiche e un access log in formato Xray: la configurazione mantiene `api`/`stats`/`policy`/`log.access`/`log.error`, gli utenti vengono aggiunti/rimossi via gRPC e il traffico è letto per utente. La lista iniziale resta scritta in `config.json` perché X-Rust richiede almeno un client per inbound all'avvio. PROXY protocol, offuscamento dell'header HTTP su TCP, `xver` di REALITY, Shadowsocks-Plugin e Shadowsocks multi-utente non AEAD/SS2022 vengono rifiutati in fase di generazione; il routing conserva solo le regole domain/ip/port/network/inboundTag e `sniffing` viene omesso.

### 5.2 Configurazione

```bash
cp config/config.yml.example config/config.yml
# modifica ApiHost / ApiKey / NodeID / NodeType / ControllerConfig secondo necessità
```

`config.yml` è pienamente compatibile con XrayR 0.9.4 upstream (chiavi insensibili alle maiuscole, conversione debole
degli scalari). Vedi l'esempio [`config/config.yml.example`](../../config/config.yml.example).

### 5.3 Esecuzione

```bash
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

Dopo l'avvio, nella **directory del file di configurazione** vengono generati / usati:

| File | Descrizione |
| --- | --- |
| `config.json` | Configurazione completa di xray-core generata dalle informazioni del nodo (riscritta a ogni cambio di nodo) |
| `access.log` | Log degli accessi predefinito quando `Log.AccessPath` è vuoto (gli IP online / l'audit dipendono da esso) |
| `cert/` | Account ACME e certificati (`cert/accounts/*.json`, `cert/certificates/<domain>.crt/.key`) |

Variabili d'ambiente comuni:

| Variabile | Ruolo |
| --- | --- |
| `XRAY_BIN` | Percorso del binario xray (`--xray` ha la precedenza) |
| `RUST_LOG` | Filtro dei log (segue `Log.Level` se non impostato: debug / info / warning / error) |
| `ACME_DIRECTORY_URL` | Sostituisce l'URL della directory ACME (per impostazione predefinita Let's Encrypt produzione; può puntare a staging) |
| `ACME_HTTP_BIND` | Indirizzo di ascolto della sfida HTTP-01, predefinito `0.0.0.0:80` |
| `DNS_HOOK` | Comando eseguito con `Provider: exec`: `<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | Impostati automaticamente sulla directory di configurazione e passati al processo figlio xray |

### 5.4 Riga di comando

```bash
xrayr version                    # stampa: XrayR 0.9.5 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # genera una coppia di chiavi REALITY
xrayr x25519 -i <chiave privata base64url>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray
```

### 5.5 Docker

Il repository fornisce un [`Dockerfile`](../../Dockerfile) (due fasi: compilazione `rust:1.83-bookworm` → esecuzione
`debian:bookworm-slim`, scarica automaticamente xray-core 1.8.20, entry point
`xrayr -c /etc/XrayR/config.yml`). Lo script di gestione `install.sh` è pensato per l'host e non per Docker.

### 5.6 Xboard

[Xboard](https://github.com/cedar2025/Xboard) riutilizza gli endpoint `UniProxy` di V2board
(`/api/v1/server/UniProxy/config`, `/user`, `/push`). Imposta `PanelType` su `Xboard` o `V2board`: entrambi usano lo
stesso client:

```yaml
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "https://tuo-dominio-del-pannello"
      ApiKey: "Xboard admin → Impostazioni di sistema → Server token"   # admin_setting('server_token')
      NodeID: 12            # ID del nodo Xboard (funziona anche il code del nodo)
      NodeType: Vless       # Vmess / Vless / Trojan / Shadowsocks
      EnableVless: false    # non serve con NodeType: Vless; funziona anche NodeType: V2ray + EnableVless: true
      VlessFlow: "xtls-rprx-vision"
```

Comportamenti dei campi Xboard già gestiti:

- gli oggetti non impostati nella configurazione del nodo arrivano come `null` o `[]` (ad es. `networkSettings`,
  `tls_settings`, `routes`) e vengono trattati come valori nulli;
- un `network` pari a `null` viene trattato come `tcp`; `network: xhttp` viene convertito in `splithttp` di
  xray-core 1.8.x;
- vengono lette entrambe le grafie dei parametri di trasporto: `networkSettings` (camelCase, usata da Xboard per
  tutti i protocolli) e `network_settings` (snake_case, V2board ≥ 1.7 per VLESS); `serviceName` / `service_name`
  sono alias;
- `networkSettings.host` sostituisce `headers.Host` su ws / httpupgrade / splithttp, e h2 usa direttamente
  `path` + `host`;
- `networkSettings.acceptProxyProtocol` abilita il PROXY protocol per nodo (in OR con
  `ControllerConfig.EnableProxyProtocol`);
- `tls_settings` contiene direttamente i parametri REALITY (`server_name` / `server_port` / `private_key` /
  `short_id`, senza `dest` né `xver`); un `server_port` vuoto ricade su `443`;
- `users[].device_limit`: il limite per utente del pannello viene usato quando `ApiConfig.DeviceLimit` è 0; un valore
  locale non nullo ha la precedenza;
- `routes[].match` (array) alimenta le regole di audit `block` e le route `dns`; `action_value` può essere vuoto.

Non ancora supportati (come nella versione Go; nessuno di questi impedisce l'avvio dei nodi
VMess/VLESS/Trojan/Shadowsocks):

- i tipi di nodo Xboard Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive;
- `multiplex`, `utls`, `ech`, `custom_outbounds`, `custom_routes`, `cert_config` a livello di nodo (usa il
  `CertConfig` locale per i certificati);
- `plugin` / `plugin_opts` SIP003 di Shadowsocks (Xboard non invia più `obfs` / `obfs_settings`);
- gli invii `alivelist` / `alive` / `status` (lo stato online del nodo viene comunque aggiornato da `touchNode` a ogni
  richiesta `/user`; il numero di dispositivi proviene dal log degli accessi locale).

---

## 6. Riferimento alla configurazione

Il riferimento completo dei campi è in [`config/config.yml.example`](../../config/config.yml.example) e `src/config.rs`. Campi di primo livello
comuni:

| Campo | Tipo | Predefinito | Descrizione |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | Livello di log di xray: `none/error/warning/info/debug` |
| `Log.AccessPath` | string | vuoto | Percorso del log degli accessi; `<directory di config>/access.log` se vuoto |
| `Log.ErrorPath` | string | vuoto | Percorso del log degli errori di xray (stdout se vuoto) |
| `DnsConfigPath` | string | vuoto | JSON DNS personalizzato (ad es. `dns.json`) |
| `RouteConfigPath` | string | vuoto | JSON di routing personalizzato (ad es. `route.json`) |
| `InboundConfigPath` | string | vuoto | Array JSON di inbound personalizzati (ad es. `custom_inbound.json`) |
| `OutboundConfigPath` | string | vuoto | Array JSON di outbound personalizzati (ad es. `custom_outbound.json`) |
| `ConnectionConfig.*` | number | 4/30/2/4/64 | Scritto in `policy.levels."0"` di xray |
| `Nodes[]` | list | — | Elenco dei nodi |

Campi `Nodes[]` comuni:

| Campo | Descrizione |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `Xboard` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | URL del pannello, chiave, ID del nodo, tipo di nodo (`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`) |
| `ApiConfig.Timeout` | Timeout delle richieste in secondi (0 → 5 s), 3 tentativi |
| `ApiConfig.EnableVless` / `VlessFlow` | Abilita VLESS e il suo flow (ad es. `xtls-rprx-vision`) |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | Limite di velocità locale (Mbps) / limite locale di dispositivi; > 0 sovrascrive il pannello |
| `ApiConfig.RuleListPath` | File locale di regole di audit (una regex per riga, id=-1) |
| `ControllerConfig.ListenIP` / `SendIP` | IP di ascolto dell'inbound / `sendThrough` dell'outbound (predefinito `0.0.0.0`) |
| `ControllerConfig.UpdatePeriodic` | Periodo di monitoraggio in secondi, predefinito 60 |
| `ControllerConfig.CertConfig` | Modalità del certificato e provider DNS-01 (`CertMode` / `CertDomain` / `Provider` / `DNSEnv`, ecc.) |

---

## 7. Architettura e flusso dei dati

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
  API HTTP del pannello ◄─►│ api/  7 client di pannello (ETag/304, tentativi, invio regole/traffico/online/illegale) │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  attività periodiche per nodo:                      │
                    │   node_monitor (sync nodo/utenti)  user_monitor (stato/traffico/online/illegale) │
                    │   cert_monitor (rinnovo ACME)                                        │
                    │ runtime/App  orchestrazione, generazione config, ricarica, riavvio xray │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    └───────┬───────────────────────────────▲────────────────────────────┘
                            │ scrive config.json, avvia      │ gRPC 127.0.0.1:<api_port>
                            │ `xray run -c config.json`      │ HandlerService.AlterInbound(Add/RemoveUser)
                            ▼                               │ StatsService.GetStats / LoggerService
                    ┌───────────────┐                       │
                    │  xray-core    │───────────────────────┘
                    │ (processo est.)│
                    └───────┬───────┘
                            │ scrive access.log
                            ▼
              common/accesslog  tail + analisi (src_ip / dest / inbound / email)
                            │ diffusione
              ┌─────────────┴──────────────┐
              ▼                            ▼
        limiter IP online/limite dispositivi   rule corrispondenza regole di audit
              │                            │
              └──── risultati aggregati e inviati da controller.user_monitor ────┘
```

- **Generazione della configurazione**: all'avvio `Log`, `api` (`HandlerService`/`StatsService`/`LoggerService`),
  `stats`, `policy`, `dns`, `inbounds`, `outbounds`, `routing` vengono uniti in `config.json`, poi
  `xray run -c config.json` avvia xray. Il tag dell'inbound corrisponde al `buildNodeTag()` Go:
  `{NodeType}_{ListenIP}_{Port}`.
- **Gestione dinamica degli utenti**: aggiunta/rimozione tramite `AlterInbound` + `AddUserOperation` /
  `RemoveUserOperation`; l'email utente è sempre `{inboundTag}|{email}|{uid}` e i contatori del traffico si chiamano
  `user>>>{email}>>>traffic>>>uplink|downlink`.
- **Log degli accessi**: sempre generato; `common/accesslog.rs` lo legge dalla fine (polling 200 ms, gestisce
  troncamento e rotazione), analizza le righe `accepted` per estrarre `src_ip`, `tcp|udp:host:port`, tag
  inbound/outbound ed `email`, poi li diffonde al limiter e al gestore delle regole.
- **Corrispondenza dei moduli**: `api/*` ↔ 7 client di pannello, `panel/panel.go` ↔ `src/runtime.rs`,
  `common/limiter` ↔ `src/common/limiter.rs` + `redis_mini.rs`, `common/mylego` ↔ `src/cert/*`,
  `app/mydispatcher` è sostituito da `src/common/accesslog.rs` + limiter/rule.

---

## 8. Differenze rispetto alla versione Go upstream e limiti noti

| Voce | Versione Go | Versione Rust |
| --- | --- | --- |
| xray-core | incorporato (con mydispatcher personalizzato) | processo `xray` esterno + gRPC locale |
| Modifica della configurazione del nodo | aggiunta/rimozione a caldo degli inbound nel processo | ricostruzione di `config.json` e riavvio di xray, nuova registrazione di tutti gli utenti (le connessioni esistenti cadono una volta) |
| Limitazione per utente / rifiuto oltre i dispositivi / blocco da regola sul piano dati | applicati direttamente nel dispatcher | decisione e contabilità complete sul piano di controllo, **il piano dati non scarta né blocca nulla** (usa `tc`/`nftables` o il supporto lato pannello) |
| Certificato TLS-ALPN-01 (`CertMode: tls`) | supportato da lego | non implementato, restituisce un errore esplicito — usa `http`/`dns`/`file` |
| Provider DNS-01 | tutti i provider di lego | `cloudflare`, `alidns`/`aliyun`, `exec`/`manual` (`DNS_HOOK`) |
| Semantica degli IP online | azzerata dopo ogni invio | finestra scorrevole (`2×UpdatePeriodic`, almeno 60 s) |
| Confine del limite globale di dispositivi | consente deviceLimit+1 IP | rifiuta un nuovo IP quando `len(ipMap) >= deviceLimit` (confine corretto) |
| Dipendenze | Go modules | alcune crate bloccate a versioni esatte per compilare senza compilatore C (vedi `Cargo.toml`) |
| Oggetti del pannello inviati come `null` / `[]` (Xboard, pannelli PHP) | `encoding/json` li ignora silenziosamente | deserializzati come valori nulli; niente più errori di avvio `invalid type: null` |
| Grafia delle chiavi di trasporto VLESS | solo `network_settings` con `EnableVless` | vince la grafia che contiene dati, quindi il `networkSettings` di Xboard funziona |
| `device_limit` per utente del pannello (Xboard) | inutilizzato (TODO) | efficace quando `ApiConfig.DeviceLimit` è 0 |
| Kernel opzionale X-Rust | non supportato | si seleziona con `--xray .../x-rust` o `--kernel xrust` (richiede X-Rust ≥ 0.1.1): VMess, VLESS (con Vision/REALITY), Trojan, Shadowsocks (incl. SS2022) su tcp/ws/httpupgrade/grpc/h2/xhttp/mkcp/quic + TLS/REALITY; API gRPC, statistiche e access log come Xray-core; utenti iniziali scritti in `config.json`; ancora niente sniffing, routing geosite/geoip, PROXY protocol, offuscamento header TCP, SS-Plugin né SS multi-utente non AEAD |

---

## 9. Compilazione dai sorgenti

Requisiti: Rust stable (edition 2021, 1.80+ consigliato).

```bash
cd xrayr-rs
cargo build --release
# risultato: target/release/xrayr (xrayr.exe su Windows)
```

Note:

- Il client HTTP usa `reqwest` + `native-tls` (schannel su Windows, nessun compilatore C richiesto; la build Linux
  richiede `pkg-config` e `libssl-dev`; macOS usa il framework Security).
- `Cargo.toml` blocca le versioni esatte di `tokio`, `reqwest`, `clap`, `native-tls` e altri per evitare la
  dipendenza `raw-dylib` di `windows-sys >= 0.60` / `windows-link` dagli strumenti MinGW; con questi blocchi
  `cargo build` funziona sulla toolchain Windows GNU senza compilatore C.
- ACME, x25519, la firma P-256 e la generazione di CSR sono interamente in Rust (`p256`, `x25519-dalek`, `sha2`,
  `hmac`, `x509-parser`).
- I file multipiattaforma vengono compilati con `--locked`; il file di lock è [`Cargo.lock`](../../Cargo.lock).

---

## 10. Test

```bash
# Test unitari (configurazione, 7 parser di pannello, costruzione di inbound/outbound/utenti,
# generazione della config xray, analisi del log degli accessi, limiter, regole, CSR/DER, helper ACME, ...)
cargo test

# Test di andata e ritorno del client gRPC (server gRPC fittizio h2 integrato, verifica i frame AlterInbound/GetStats/RestartLogger)
cargo test --test grpc_roundtrip

# Test di fumo end-to-end: pannello SSpanel simulato + fake-xray (implementa l'API gRPC e scrive il log degli accessi) + App reale
cargo test --features test-utils --test runtime_smoke -- --nocapture
```

`fake-xray` (`src/bin/fake_xray.rs`) viene compilato solo con la feature `test-utils` e non entra mai nel binario di
release. Risultato attuale: **62 test unitari + 2 test di integrazione gRPC + 1 test di fumo end-to-end, tutti
superati**.
Il test end-to-end copre: recupero nodo/utenti → generazione di `config.json` → avvio di xray → `AddUser` gRPC →
lettura/invio/azzeramento del traffico → analisi del log degli accessi → invio degli IP online → invio delle
corrispondenze delle regole di audit.

---

## 11. Struttura del progetto

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── LICENSE                     # MPL-2.0
├── README.md                   # cinese semplificato
├── docs/readme/                # README.en.md / README.fr.md / README.it.md / README.de.md / README.es.md
├── install.sh                  # script di gestione Linux
├── .github/workflows/release.yml
├── config/                     # configurazione di esempio (identica a release/config upstream, con geoip.dat/geosite.dat)
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI, logging, ciclo di ricarica a caldo
│   ├── lib.rs
│   ├── config.rs               # modello di configurazione, parsing insensibile alle maiuscole, valori predefiniti
│   ├── runtime.rs              # App: orchestrazione, ciclo di vita di xray, diffusione eventi di accesso, ricarica
│   ├── api/                    # client API dei pannelli (7 implementazioni + mod.rs)
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / gestione del processo
│   ├── service/controller.rs   # monitoraggio e invio di nodo/utenti/certificati
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod (CertManager)
└── tests/
    ├── grpc_roundtrip.rs
    └── runtime_smoke.rs
```

---

## 12. FAQ

**D: Perché serve fornire xray-core separatamente?**
R: La versione Rust usa un'architettura a core esterno e non incorpora xray-core. Lo script di installazione Linux in
un comando lo scarica automaticamente; sulle altre piattaforme fornisci `xray` v1.8.20 o successivo e indicalo con
`--xray` o `XRAY_BIN`.

**D: Ho configurato limiti di velocità / limiti di dispositivi / regole di audit, perché non si applicano sul piano
dati?**
R: xray-core standard non supporta il dispatcher personalizzato della versione Go (limitazione per utente e rifiuto
a livello di connessione). La versione Rust decide, conta e invia tutto sul piano di controllo, ma non scarta pacchetti
né disconnette. Per applicarli davvero, gestisci gli IP sorgente con `tc`/`nftables` sul server, oppure affidati al
pannello che disconnette l'utente.

**D: Le connessioni cadono quando cambiano le informazioni del nodo?**
R: Sì, brevemente. Al cambio di nodo la versione Rust ricostruisce `config.json`, riavvia xray e poi registra di nuovo
tutti gli utenti del nodo. È la principale differenza con la sostituzione a caldo in processo della versione Go.

**D: `install.sh` può essere usato dentro Docker?**
R: No. Lo script è pensato per l'host (systemd / SysV init). Per i container usa il `Dockerfile` o scrivi la tua
orchestrazione.

**D: Perché non c'è una pagina Packages per la release?**
R: Questo progetto pubblica binari nella pagina Releases, non su GitHub Packages (immagini di container / registri
di pacchetti).

**D: Perché `CertMode: tls` (TLS-ALPN-01) restituisce un errore?**
R: TLS-ALPN-01 non è implementato con dipendenze Rust pure; usa invece la modalità `http`, `dns` o `file`.

---

## 13. Licenza e ringraziamenti

- Rilasciato sotto la [Mozilla Public License 2.0](../../LICENSE).
- Progettazione, struttura della configurazione e comportamento si ispirano a [XrayR](https://git.ftpd.top/subgate/XrayR)
  (Go, 0.9.4).
- Il piano dati si basa su [Xray-core](https://github.com/XTLS/Xray-core) (v1.8.20 o successivo).
