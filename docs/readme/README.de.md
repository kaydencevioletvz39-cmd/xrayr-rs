# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](../../LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](../../README.md) | [English](README.en.md) | [Français](README.fr.md) | [Italiano](README.it.md) | [Deutsch](README.de.md) | [Español](README.es.md)

**Multi-Panel-Backend-Verwaltungsframework für Xray-core · Rust-Neuimplementierung · Version 0.9.5**

XrayR-rs ist eine Rust-Neuimplementierung von [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR) (Go). Es behält die
gleiche `config.yml`-Struktur, die gleichen 7 Panel-API-Protokolle (das V2board-Protokoll ist auch mit Xboard
kompatibel), die gleichen Inbound-Tag-Regeln und das gleiche Zertifikatsverzeichnis wie das Original, verlagert das
früher eingebettete xray-core aber in einen **separaten `xray`-Prozess mit lokaler gRPC-Steuerung**: Der Rust-Prozess
übernimmt die Kontrollebene (Panel-API, Konfigurationserzeugung, Zertifikate, Benutzersynchronisierung,
Verkehrszählung und -meldung, Online-Geräte, Audit-Regeln), xray-core die Datenebene.

---

## Inhalt

- [1. Funktionsübersicht](#1-funktionsübersicht)
- [2. Unterstützte Plattformen und Downloads](#2-unterstützte-plattformen-und-downloads)
- [3. Ein-Klick-Installation (Linux)](#3-ein-klick-installation-linux)
- [4. Befehle des Verwaltungsskripts](#4-befehle-des-verwaltungsskripts)
- [5. Manuelle Bereitstellung](#5-manuelle-bereitstellung)
- [6. Konfigurationsreferenz](#6-konfigurationsreferenz)
- [7. Architektur und Datenfluss](#7-architektur-und-datenfluss)
- [8. Unterschiede zur Go-Version und bekannte Einschränkungen](#8-unterschiede-zur-go-version-und-bekannte-einschränkungen)
- [9. Aus dem Quellcode bauen](#9-aus-dem-quellcode-bauen)
- [10. Tests](#10-tests)
- [11. Projektstruktur](#11-projektstruktur)
- [12. FAQ](#12-faq)
- [13. Lizenz und Danksagung](#13-lizenz-und-danksagung)

---

## 1. Funktionsübersicht

| Kategorie | Fähigkeit |
| --- | --- |
| Panel-Typen | SSpanel, NewV2board / V2board / Xboard, PMpanel, Proxypanel, V2RaySocks, GoV2Panel, BunPanel |
| Knotenprotokolle | VMess, VLESS (inkl. Flow `xtls-rprx-vision`), Trojan, Shadowsocks (inkl. 2022-Mehrbenutzer), Shadowsocks-Plugin (doppelter Inbound), dokodemo-door |
| Transporte | tcp, ws/websocket, http/h2, grpc, quic, httpupgrade, splithttp, mkcp / domainsocket (durchgereicht) |
| Sicherheit | TLS (Zertifikatsdateien / ACME), REALITY (lokale Konfiguration oder vom Panel geliefert), `rejectUnknownSni`, Fallback (VLESS/Trojan), ProxyProtocol, Sniffing |
| Zertifikate | `none` / `file` / `http` (HTTP-01) / `dns` (DNS-01: Cloudflare, Alibaba Cloud alidns, externer exec-Hook); automatische Erneuerung alle 30 Tage |
| Benutzerverwaltung | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`, inkrementelles Hinzufügen/Entfernen |
| Verkehrszählung | Auslesen über gRPC `StatsService.GetStats`, Zurücksetzen (`reset=true`) nach erfolgreicher Meldung |
| Online-Geräte | Gleitfenster-Zählung auf Basis des Zugriffsprotokolls + lokale / globale (Redis) Gerätebegrenzung |
| Ratenbegrenzung | min(Knotenrate, Benutzerrate); Token-Bucket; Automatik-Zustandsmaschine (WarnTimes / LimitSpeed / LimitDuration) |
| Audit-Regeln | Panel-Regeln + lokale `rulelist`; Zielabgleich im Zugriffsprotokoll; Meldung über `ReportIllegal` |
| Hot Reload | 1-s-mtime-Abfrage + 3-s-Entprellung, alte Instanz beenden und neu starten |
| Kommandozeile | `xrayr [-c config] [--xray bin]`, `xrayr version`, `xrayr x25519 [-i key]` |
| Betriebsskript | Ein-Klick-Installation / Update / Deinstallation / Start-Stopp / Status / Logs / Autostart / Version / Selbstaktualisierung des Skripts (systemd, Rückfall auf SysV init) |

---

## 2. Unterstützte Plattformen und Downloads

Vorkompilierte Binärdateien werden auf der [Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)-Seite
veröffentlicht (nicht über GitHub Packages):

| Plattform | Architektur | Datei |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

Das Pushen eines `v*`-Tags löst [`.github/workflows/release.yml`](../../.github/workflows/release.yml) aus, das die
genannten Dateien auf den nativen Runnern der jeweiligen Plattform baut und veröffentlicht.

> XrayR-rs bettet xray-core nicht ein. Das Linux-Installationsskript lädt und installiert xray-core automatisch;
> unter Windows / macOS lade [Xray-core](https://github.com/XTLS/Xray-core/releases) v1.8.20 oder neuer selbst herunter
> und gib den Pfad mit `--xray` an.

---

## 3. Ein-Klick-Installation (Linux)

Für Linux-Hosts (systemd, mit Rückfall auf SysV init). **Nicht für Docker geeignet**:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

Oder mit wget:

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

Danach erscheint das Verwaltungsmenü; die Auswahl `1. 安装 XrayR` (Installieren) erledigt automatisch:

1. `xrayr` herunterladen und installieren (bevorzugt die vorkompilierte Binärdatei aus dem GitHub-Release, sonst
   Build aus dem Quellcode);
2. xray-core nach `/usr/local/bin/xray` installieren;
3. Standardkonfiguration nach `/etc/XrayR/` schreiben (vorhandene Dateien werden nie überschrieben);
4. den Dienst `xrayr` registrieren und starten (systemd-Unit oder `/etc/init.d/xrayr`) sowie Autostart aktivieren;
5. das Verwaltungsskript nach `/usr/local/XrayR/install.sh` speichern und den Befehl `/usr/local/bin/xrayr` anlegen
   (danach öffnet die Eingabe von `xrayr` das Menü).

Vor der Installation zeigt das Skript die verfügbaren Kerne: `1) Xray-core` (Standard, vollständig) oder `2) X-Rust` (optionaler Rust-Kern, [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) ≥ 0.1.1; gleiche gRPC-API, Verkehrsstatistik und Access-Log wie Xray-core). Nicht interaktiv: `--kernel xrust` oder `KERNEL=xrust`; später wechseln über Menü `11. Kernel wechseln` oder `xrayr switch-kernel`.

Menü (die Ausgabe des Skripts ist auf Chinesisch):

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

Installationsorte:

| Element | Pfad |
| --- | --- |
| Programm | `/usr/local/XrayR/xrayr` |
| Konfiguration | `/etc/XrayR/config.yml` |
| xray-core | `/usr/local/bin/xray` |
| Dienstname | `xrayr` |
| Verwaltungsskript | `/usr/local/XrayR/install.sh` |
| Befehls-Einstieg | `/usr/local/bin/xrayr` (`xrayr` eingeben öffnet das Verwaltungsmenü) |

Nach der Installation `/etc/XrayR/config.yml` bearbeiten und mindestens `ApiHost` / `ApiKey` / `NodeID` / `NodeType`
in `Nodes[].ApiConfig` ausfüllen. Nach dem Speichern lädt XrayR automatisch neu (ca. 3 Sekunden); ein Neustart
funktioniert ebenfalls.

Nach Abschluss der Installation `xrayr` eingeben und Enter drücken, um das Verwaltungsmenü erneut zu öffnen (das
Installationsskript legt den Befehl `/usr/local/bin/xrayr` an):

```bash
xrayr                 # Verwaltungsmenü öffnen
xrayr status          # entspricht bash install.sh status
xrayr restart         # entspricht bash install.sh restart
xrayr version         # Version anzeigen
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray   # die echte Binärdatei im Vordergrund starten
xrayr x25519          # REALITY-Schlüsselpaar erzeugen (wird an die echte Binärdatei weitergegeben)
```

Weiterleitungsregeln des Befehls: keine Argumente → Verwaltungsmenü; `-c` / `--config` / `x25519` / `-V` /
`--version` → die echte Binärdatei `/usr/local/XrayR/xrayr`; jedes andere Argument → Unterbefehl des
Verwaltungsskripts. Die Deinstallation entfernt diesen Einstieg ebenfalls (nur wenn er von diesem Skript erzeugt
wurde).

---

## 4. Befehle des Verwaltungsskripts

Nach der Installation ersetzt `xrayr <Befehl>` das `bash install.sh <Befehl>` (entspricht
`bash /usr/local/XrayR/install.sh <Befehl>`):

```bash
xrayr                             # interaktives Menü (entspricht bash install.sh)
xrayr config                      # Konfiguration bearbeiten (/etc/XrayR/config.yml)
xrayr install                     # installieren
xrayr update                      # xrayr-Binärdatei aktualisieren (Konfiguration bleibt erhalten)
xrayr uninstall                   # deinstallieren (behält /etc/XrayR; --purge entfernt es ebenfalls)
xrayr start|stop|restart
xrayr status
xrayr log                         # Logs verfolgen (journalctl unter systemd, sonst tail /var/log/xrayr.log)
xrayr enable|disable              # Autostart aktivieren / deaktivieren
xrayr version
xrayr upgrade-script              # Verwaltungsskript vom Branch main aktualisieren (und den xrayr-Befehl erneuern)
xrayr switch-kernel               # Kernel wechseln (Xray-core / X-Rust)
```

Optionale Umgebungsvariablen:

| Variable | Beschreibung |
| --- | --- |
| `XRAYR_BIN` | Pfad zu einer lokalen xrayr-Binärdatei (entspricht `--local <path>`) |
| `XRAY_BIN` | Pfad zu xray-core (Standard `/usr/local/bin/xray`) |
| `XRAY_VERSION` | xray-core-Version (Standard `1.8.20`) |
| `XRAYR_ASSET` | Überschreibt das Datei-Suffix des Releases (Standard nach Architektur: `amd64` / `arm64` / `armv7`) |

Reihenfolge der Binärdatei-Auflösung: `XRAYR_BIN` → `target/release/xrayr` im Repository → Release-Datei
`xrayr-linux-{amd64,arm64,armv7}` → Build aus dem Quellcode (installiert automatisch die Rust-Toolchain).

---

## 5. Manuelle Bereitstellung

### 5.1 xray-core vorbereiten

Benötigt wird eine `xray`-Ausführungsdatei (unter Windows `xray.exe`) von **Xray-core v1.8.20 oder neuer**:

- im `PATH`; oder
- angegeben über `--xray /path/to/xray`; oder
- über die Umgebungsvariable `XRAY_BIN=/path/to/xray` gesetzt.

[X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) ist ebenfalls nutzbar: `--xray /usr/local/bin/x-rust` oder `XRAY_BIN=/usr/local/bin/x-rust` (Erkennung am Dateinamen; `XRAYR_KERNEL=xray|xrust` erzwingt die Wahl). X-Rust ≥ 0.1.1 bietet ebenfalls die gRPC-API, Statistiken und ein Access-Log im Xray-Format: die Konfiguration behält `api`/`stats`/`policy`/`log.access`/`log.error`, Benutzer werden per gRPC hinzugefügt/entfernt und der Verkehr pro Benutzer gelesen. Die initiale Benutzerliste steht weiterhin in `config.json`, weil X-Rust beim Start mindestens einen Client pro Inbound verlangt. PROXY protocol, HTTP-Header-Verschleierung auf TCP, REALITY-`xver`, Shadowsocks-Plugin sowie Shadowsocks-Mehrbenutzerbetrieb außer AEAD/SS2022 werden beim Erzeugen der Konfiguration abgelehnt; beim Routing bleiben nur domain/ip/port/network/inboundTag-Regeln erhalten und `sniffing` entfällt.

### 5.2 Konfiguration

```bash
cp config/config.yml.example config/config.yml
# ApiHost / ApiKey / NodeID / NodeType / ControllerConfig nach Bedarf anpassen
```

`config.yml` ist vollständig mit XrayR 0.9.4 kompatibel (Schlüssel unabhängig von Groß-/Kleinschreibung, schwache
Skalar-Typumwandlung). Beispiel siehe [`config/config.yml.example`](../../config/config.yml.example).

### 5.3 Ausführen

```bash
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

Nach dem Start werden **im Verzeichnis der Konfigurationsdatei** erzeugt / verwendet:

| Datei | Beschreibung |
| --- | --- |
| `config.json` | Vollständige xray-core-Konfiguration aus den aktuellen Knoteninformationen (wird bei jeder Knotenänderung neu geschrieben) |
| `access.log` | Standard-Zugriffsprotokoll, wenn `Log.AccessPath` leer ist (Online-IPs / Audit hängen davon ab) |
| `cert/` | ACME-Konto und Zertifikate (`cert/accounts/*.json`, `cert/certificates/<domain>.crt/.key`) |

Häufige Umgebungsvariablen:

| Variable | Zweck |
| --- | --- |
| `XRAY_BIN` | Pfad zur xray-Binärdatei (`--xray` hat Vorrang) |
| `RUST_LOG` | Log-Filter (folgt `Log.Level`, wenn nicht gesetzt: debug / info / warning / error) |
| `ACME_DIRECTORY_URL` | ACME-Verzeichnis-URL überschreiben (Standard Let's Encrypt Produktion; kann auf Staging zeigen) |
| `ACME_HTTP_BIND` | Listen-Adresse der HTTP-01-Challenge, Standard `0.0.0.0:80` |
| `DNS_HOOK` | Befehl für `Provider: exec`: `<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | Werden automatisch auf das Konfigurationsverzeichnis gesetzt und an den xray-Kindprozess übergeben |

### 5.4 Kommandozeile

```bash
xrayr version                    # Ausgabe: XrayR 0.9.5 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # REALITY-Schlüsselpaar erzeugen
xrayr x25519 -i <base64url-Privatschlüssel>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray
```

### 5.5 Docker

Das Repository enthält ein [`Dockerfile`](../../Dockerfile) (zweistufig: Build mit `rust:1.83-bookworm` → Laufzeit
`debian:bookworm-slim`, lädt xray-core 1.8.20 automatisch, Einstiegspunkt `xrayr -c /etc/XrayR/config.yml`). Das
Verwaltungsskript `install.sh` ist für den Host gedacht und nicht für Docker.

### 5.6 Xboard

[Xboard](https://github.com/cedar2025/Xboard) nutzt die `UniProxy`-Endpunkte von V2board
(`/api/v1/server/UniProxy/config`, `/user`, `/push`). `PanelType` kann `Xboard` oder `V2board` sein — beide verwenden
denselben Client:

```yaml
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "https://dein-panel-domain"
      ApiKey: "Xboard admin → Systemeinstellungen → Server token"   # admin_setting('server_token')
      NodeID: 12            # Xboard-Knoten-ID (der Knoten-Code funktioniert auch)
      NodeType: Vless       # Vmess / Vless / Trojan / Shadowsocks
      EnableVless: false    # bei NodeType: Vless nicht nötig; NodeType: V2ray + EnableVless: true funktioniert auch
      VlessFlow: "xtls-rprx-vision"
```

Bereits unterstütztes Xboard-Feldverhalten:

- nicht gesetzte Objekte in der Knotenkonfiguration kommen als `null` oder `[]` an (z. B. `networkSettings`,
  `tls_settings`, `routes`) und werden als Nullwerte behandelt;
- `network: null` wird als `tcp` behandelt; `network: xhttp` wird auf `splithttp` von xray-core 1.8.x abgebildet;
- beide Schreibweisen der Transportparameter werden gelesen: `networkSettings` (camelCase, von Xboard für alle
  Protokolle verwendet) und `network_settings` (snake_case, V2board ≥ 1.7 für VLESS); `serviceName` / `service_name`
  sind Aliasse;
- `networkSettings.host` überschreibt `headers.Host` bei ws / httpupgrade / splithttp, h2 nutzt direkt
  `path` + `host`;
- `networkSettings.acceptProxyProtocol` aktiviert das PROXY-Protokoll pro Knoten (ODER-verknüpft mit
  `ControllerConfig.EnableProxyProtocol`);
- `tls_settings` enthält direkt die REALITY-Parameter (`server_name` / `server_port` / `private_key` / `short_id`,
  ohne `dest` und `xver`); ein leeres `server_port` fällt auf `443` zurück;
- `users[].device_limit`: das Benutzerlimit des Panels gilt, wenn `ApiConfig.DeviceLimit` 0 ist; ein lokaler Wert
  ungleich 0 hat Vorrang;
- `routes[].match` (Array) speist die `block`-Auditregeln und `dns`-Routen; `action_value` darf leer sein.

Derzeit nicht unterstützt (wie in der Go-Version; nichts davon verhindert den Start von
VMess/VLESS/Trojan/Shadowsocks-Knoten):

- die Xboard-Knotentypen Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive;
- `multiplex`, `utls`, `ech`, `custom_outbounds`, `custom_routes`, `cert_config` auf Knotenebene (für Zertifikate
  die lokale `CertConfig` verwenden);
- Shadowsocks-SIP003-`plugin` / `plugin_opts` (Xboard sendet kein `obfs` / `obfs_settings` mehr);
- Meldungen an `alivelist` / `alive` / `status` (der Online-Status des Knotens wird weiterhin durch `touchNode` bei
  jedem `/user`-Abruf aktualisiert; die Geräteanzahl stammt aus dem lokalen Zugriffsprotokoll).

---

## 6. Konfigurationsreferenz

Die vollständige Feldreferenz steht in [`config/config.yml.example`](../../config/config.yml.example) und `src/config.rs`. Häufige Felder der
obersten Ebene:

| Feld | Typ | Standard | Beschreibung |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | xray-Log-Level: `none/error/warning/info/debug` |
| `Log.AccessPath` | string | leer | Pfad des Zugriffsprotokolls; bei leer `<Konfigverzeichnis>/access.log` |
| `Log.ErrorPath` | string | leer | Pfad des xray-Fehlerprotokolls (bei leer stdout) |
| `DnsConfigPath` | string | leer | Eigenes DNS-JSON (z. B. `dns.json`) |
| `RouteConfigPath` | string | leer | Eigenes Routing-JSON (z. B. `route.json`) |
| `InboundConfigPath` | string | leer | Eigenes Inbound-JSON-Array (z. B. `custom_inbound.json`) |
| `OutboundConfigPath` | string | leer | Eigenes Outbound-JSON-Array (z. B. `custom_outbound.json`) |
| `ConnectionConfig.*` | number | 4/30/2/4/64 | Wird in `policy.levels."0"` von xray geschrieben |
| `Nodes[]` | list | — | Knotenliste |

Häufige Felder in `Nodes[]`:

| Feld | Beschreibung |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `Xboard` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | Panel-URL, Schlüssel, Knoten-ID, Knotentyp (`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`) |
| `ApiConfig.Timeout` | Zeitüberschreitung der Anfragen in Sekunden (0 → 5 s), 3 Wiederholungen |
| `ApiConfig.EnableVless` / `VlessFlow` | VLESS und seinen Flow aktivieren (z. B. `xtls-rprx-vision`) |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | Lokale Ratenbegrenzung (Mbps) / lokale Gerätebegrenzung; > 0 überschreibt das Panel |
| `ApiConfig.RuleListPath` | Lokale Audit-Regeldatei (eine Regex pro Zeile, id=-1) |
| `ControllerConfig.ListenIP` / `SendIP` | Listen-IP des Inbounds / `sendThrough` des Outbounds (Standard `0.0.0.0`) |
| `ControllerConfig.UpdatePeriodic` | Überwachungsintervall in Sekunden, Standard 60 |
| `ControllerConfig.CertConfig` | Zertifikatsmodus und DNS-01-Provider (`CertMode` / `CertDomain` / `Provider` / `DNSEnv` usw.) |

---

## 7. Architektur und Datenfluss

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
  Panel-HTTP-API ◄───►│ api/  7 Panel-Clients (ETag/304, Wiederholungen, Regel-/Verkehrs-/Online-/Illegal-Meldung) │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  periodische Aufgaben pro Knoten:                  │
                    │   node_monitor (Knoten-/Benutzersync)  user_monitor (Status/Verkehr/Online/Illegal) │
                    │   cert_monitor (ACME-Erneuerung)                                     │
                    │ runtime/App  Orchestrierung, Konfigerzeugung, Hot Reload, xray-Neustart │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    └───────┬───────────────────────────────▲────────────────────────────┘
                            │ schreibt config.json, startet │ gRPC 127.0.0.1:<api_port>
                            │ `xray run -c config.json`      │ HandlerService.AlterInbound(Add/RemoveUser)
                            ▼                               │ StatsService.GetStats / LoggerService
                    ┌───────────────┐                       │
                    │  xray-core    │───────────────────────┘
                    │ (externer Prozess)│
                    └───────┬───────┘
                            │ schreibt access.log
                            ▼
              common/accesslog  tail + Analyse (src_ip / dest / inbound / email)
                            │ Verteilung
              ┌─────────────┴──────────────┐
              ▼                            ▼
        limiter Online-IPs/Gerätebegrenzung   rule Abgleich der Audit-Regeln
              │                            │
              └──── Ergebnisse aggregiert und von controller.user_monitor gemeldet ────┘
```

- **Konfigurationserzeugung**: Beim Start werden `Log`, `api` (`HandlerService`/`StatsService`/`LoggerService`),
  `stats`, `policy`, `dns`, `inbounds`, `outbounds`, `routing` zu `config.json` zusammengeführt, danach startet
  `xray run -c config.json` xray. Der Inbound-Tag entspricht dem Go-`buildNodeTag()`: `{NodeType}_{ListenIP}_{Port}`.
- **Dynamische Benutzerverwaltung**: Hinzufügen/Entfernen über `AlterInbound` + `AddUserOperation` /
  `RemoveUserOperation`; Benutzer-E-Mails lauten immer `{inboundTag}|{email}|{uid}`, die Verkehrszähler heißen
  `user>>>{email}>>>traffic>>>uplink|downlink`.
- **Zugriffsprotokoll**: wird immer erzeugt; `common/accesslog.rs` liest es vom Ende (200-ms-Abfrage, behandelt
  Kürzung und Rotation), parst `accepted`-Zeilen zu `src_ip`, `tcp|udp:host:port`, Inbound-/Outbound-Tag und `email`
  und verteilt sie an Limiter und Regelverwaltung.
- **Modulzuordnung**: `api/*` ↔ 7 Panel-Clients, `panel/panel.go` ↔ `src/runtime.rs`, `common/limiter` ↔
  `src/common/limiter.rs` + `redis_mini.rs`, `common/mylego` ↔ `src/cert/*`, `app/mydispatcher` wird durch
  `src/common/accesslog.rs` + Limiter/Regeln ersetzt.

---

## 8. Unterschiede zur Go-Version und bekannte Einschränkungen

| Punkt | Go-Version | Rust-Version |
| --- | --- | --- |
| xray-core | eingebettet (mit angepasstem mydispatcher) | externer `xray`-Prozess + lokales gRPC |
| Änderung der Knotenkonfiguration | Hot-Add/Remove von Inbounds im Prozess | `config.json` neu bauen und xray neu starten, alle Benutzer neu registrieren (bestehende Verbindungen brechen einmal ab) |
| Ratenbegrenzung pro Benutzer / Geräteabweisung / Regelblockierung in der Datenebene | direkt im Dispatcher wirksam | vollständige Entscheidung und Buchführung in der Kontrollebene, **die Datenebene verwirft und blockiert nichts** (`tc`/`nftables` oder Panel-Unterstützung nötig) |
| Zertifikat TLS-ALPN-01 (`CertMode: tls`) | von lego unterstützt | nicht implementiert, liefert einen klaren Fehler — `http`/`dns`/`file` verwenden |
| DNS-01-Provider | alle lego-Provider | `cloudflare`, `alidns`/`aliyun`, `exec`/`manual` (`DNS_HOOK`) |
| Semantik der Online-IPs | nach jeder Meldung zurückgesetzt | Gleitfenster (`2×UpdatePeriodic`, mindestens 60 s) |
| Grenze der globalen Gerätebegrenzung | erlaubt deviceLimit+1 IPs | lehnt eine neue IP ab, sobald `len(ipMap) >= deviceLimit` (Grenze korrigiert) |
| Abhängigkeiten | Go modules | einige Crates auf exakte Versionen festgelegt, um ohne C-Compiler zu bauen (siehe `Cargo.toml`) |
| Vom Panel gesendete Objekte als `null` / `[]` (Xboard, PHP-Panels) | `encoding/json` ignoriert sie stillschweigend | als Nullwerte deserialisiert; kein Startabbruch mehr wegen `invalid type: null` |
| Schreibweise der VLESS-Transportparameter | mit `EnableVless` nur `network_settings` | die Schreibweise mit Daten gewinnt, daher funktioniert Xboards `networkSettings` |
| Panel-Benutzer-`device_limit` (Xboard) | ungenutzt (TODO) | wirksam, wenn `ApiConfig.DeviceLimit` 0 ist |
| Optionaler Kern X-Rust | nicht unterstützt | Auswahl über `--xray .../x-rust` oder `--kernel xrust` (X-Rust ≥ 0.1.1 nötig): VMess, VLESS (inkl. Vision/REALITY), Trojan, Shadowsocks (inkl. SS2022) über tcp/ws/httpupgrade/grpc/h2/xhttp/mkcp/quic + TLS/REALITY; gRPC-API, Statistiken und Access-Log wie Xray-core; initiale Benutzer in `config.json`; weiterhin kein Sniffing, kein geosite/geoip-Routing, kein PROXY protocol, keine TCP-Header-Verschleierung, kein SS-Plugin und kein Nicht-AEAD-Mehrbenutzer-SS |

---

## 9. Aus dem Quellcode bauen

Voraussetzungen: Rust stable (Edition 2021, 1.80+ empfohlen).

```bash
cd xrayr-rs
cargo build --release
# Ergebnis: target/release/xrayr (unter Windows xrayr.exe)
```

Hinweise:

- Der HTTP-Client nutzt `reqwest` + `native-tls` (unter Windows schannel, kein C-Compiler nötig; Linux-Builds
  benötigen `pkg-config` und `libssl-dev`; macOS nutzt das Security-Framework).
- `Cargo.toml` legt die genauen Versionen von `tokio`, `reqwest`, `clap`, `native-tls` usw. fest, um die
  `raw-dylib`-Abhängigkeit von `windows-sys >= 0.60` / `windows-link` von MinGW-Werkzeugen zu vermeiden; mit diesen
  Festlegungen funktioniert `cargo build` auf der Windows-GNU-Toolchain ohne C-Compiler.
- ACME, x25519, P-256-Signaturen und CSR-Erzeugung sind vollständig in Rust umgesetzt (`p256`, `x25519-dalek`,
  `sha2`, `hmac`, `x509-parser`).
- Die Multi-Plattform-Dateien werden mit `--locked` gebaut; die Lock-Datei ist [`Cargo.lock`](../../Cargo.lock).

---

## 10. Tests

```bash
# Unit-Tests (Konfiguration, 7 Panel-Parser, Inbound-/Outbound-/Benutzer-Builder, xray-Konfigerzeugung,
# Zugriffsprotokoll-Parser, Limiter, Regeln, CSR/DER, ACME-Hilfsfunktionen usw.)
cargo test

# gRPC-Client-Roundtrip-Tests (integrierter h2-Mock-gRPC-Server prüft AlterInbound/GetStats/RestartLogger-Frames)
cargo test --test grpc_roundtrip

# End-to-End-Smoke-Test: simuliertes SSpanel + fake-xray (implementiert die gRPC-API und schreibt das Zugriffsprotokoll) + echte App
cargo test --features test-utils --test runtime_smoke -- --nocapture
```

`fake-xray` (`src/bin/fake_xray.rs`) wird nur mit dem Feature `test-utils` kompiliert und gelangt nie in die
Release-Binärdatei. Aktuelles Ergebnis: **62 Unit-Tests + 2 gRPC-Integrationstests + 1 End-to-End-Smoke-Test, alle
bestanden**.
Der End-to-End-Test deckt ab: Knoten-/Benutzerabruf → Erzeugung von `config.json` → xray-Start → gRPC `AddUser` →
Verkehr lesen/melden/zurücksetzen → Zugriffsprotokoll-Analyse → Online-IP-Meldung → Meldung von Audit-Regeltreffern.

---

## 11. Projektstruktur

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── LICENSE                     # MPL-2.0
├── README.md                   # vereinfachtes Chinesisch
├── docs/readme/                # README.en.md / README.fr.md / README.it.md / README.de.md / README.es.md
├── install.sh                  # Linux-Verwaltungsskript
├── .github/workflows/release.yml
├── config/                     # Beispielkonfiguration (identisch zu release/config des Originals, inkl. geoip.dat/geosite.dat)
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI, Logging, Hot-Reload-Schleife
│   ├── lib.rs
│   ├── config.rs               # Konfigurationsmodell, Parsing ohne Groß-/Kleinschreibung, Standardwerte
│   ├── runtime.rs              # App: Orchestrierung, xray-Lebenszyklus, Zugriffsereignisse, Reload bei Knotenwechsel
│   ├── api/                    # Panel-API-Clients (7 Implementierungen + mod.rs)
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / Prozessverwaltung
│   ├── service/controller.rs   # Überwachung und Meldung von Knoten/Benutzern/Zertifikaten
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod (CertManager)
└── tests/
    ├── grpc_roundtrip.rs
    └── runtime_smoke.rs
```

---

## 12. FAQ

**F: Warum muss xray-core separat bereitgestellt werden?**
A: Die Rust-Version nutzt eine Architektur mit externem Kern und bettet xray-core nicht ein. Das
Ein-Klick-Installationsskript für Linux lädt es automatisch herunter; auf anderen Plattformen stelle `xray` v1.8.20
oder neuer bereit und gib es über `--xray` oder `XRAY_BIN` an.

**F: Ich habe Ratenbegrenzungen / Gerätebegrenzungen / Audit-Regeln konfiguriert, warum wirken sie nicht in der
Datenebene?**
A: Stock-xray-core unterstützt den angepassten Dispatcher der Go-Version nicht (Ratenbegrenzung pro Benutzer und
Ablehnung auf Verbindungsebene). Die Rust-Version trifft die Entscheidung, führt Buch und meldet vollständig in der
Kontrollebene, verwirft aber keine Pakete und trennt keine Verbindungen. Für echte Durchsetzung behandle Quell-IPs
auf dem Server mit `tc`/`nftables` oder verlasse dich darauf, dass das Panel den Benutzer offline schaltet.

**F: Brechen Verbindungen ab, wenn sich Knoteninformationen ändern?**
A: Ja, kurz. Bei einer Knotenänderung baut die Rust-Version `config.json` neu, startet xray neu und registriert
danach alle Knotenbenutzer erneut. Das ist der Hauptunterschied zum In-Process-Hot-Swap der Go-Version.

**F: Kann `install.sh` in Docker verwendet werden?**
A: Nein. Das Skript richtet sich an den Host (systemd / SysV init). Für Container verwende das `Dockerfile` oder
schreibe deine eigene Orchestrierung.

**F: Warum gibt es keine Packages-Seite für das Release?**
A: Dieses Projekt veröffentlicht Binärdateien unter Releases, nicht über GitHub Packages (Container-Images /
Paketregister).

**F: Warum schlägt `CertMode: tls` (TLS-ALPN-01) fehl?**
A: TLS-ALPN-01 ist mit reinen Rust-Abhängigkeiten nicht implementiert; verwende stattdessen `http`, `dns` oder `file`.

---

## 13. Lizenz und Danksagung

- Veröffentlicht unter der [Mozilla Public License 2.0](../../LICENSE).
- Design, Konfigurationsstruktur und Verhalten orientieren sich an [XrayR](https://git.ftpd.top/subgate/XrayR)
  (Go, 0.9.4).
- Die Datenebene basiert auf [Xray-core](https://github.com/XTLS/Xray-core) (v1.8.20 oder neuer).
