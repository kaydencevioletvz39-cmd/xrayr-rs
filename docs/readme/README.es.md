# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](../../LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](../../README.md) | [English](README.en.md) | [Français](README.fr.md) | [Italiano](README.it.md) | [Deutsch](README.de.md) | [Español](README.es.md)

**Framework de gestión de backends Xray-core multipanel · Reescritura en Rust · Versión 0.9.5**

XrayR-rs es una reescritura en Rust de [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR) (Go). Mantiene la misma
estructura de `config.yml`, los mismos 7 protocolos de API de paneles (el protocolo V2board también es compatible con
Xboard), las mismas reglas de etiquetas de inbound y la misma estructura de directorios de certificados que el
original, pero sustituye el xray-core antes integrado por una arquitectura de **proceso `xray` externo + control gRPC
local**: el proceso Rust se encarga del plano de control (API del panel, generación de configuración, certificados,
sincronización de usuarios, contabilidad y envío de tráfico, dispositivos en línea, reglas de auditoría), mientras que
xray-core se encarga del plano de datos.

---

## Índice

- [1. Descripción general de funciones](#1-descripción-general-de-funciones)
- [2. Plataformas compatibles y descargas](#2-plataformas-compatibles-y-descargas)
- [3. Instalación con un solo comando (Linux)](#3-instalación-con-un-solo-comando-linux)
- [4. Comandos del script de gestión](#4-comandos-del-script-de-gestión)
- [5. Despliegue manual](#5-despliegue-manual)
- [6. Referencia de configuración](#6-referencia-de-configuración)
- [7. Arquitectura y flujo de datos](#7-arquitectura-y-flujo-de-datos)
- [8. Diferencias con la versión Go original y limitaciones conocidas](#8-diferencias-con-la-versión-go-original-y-limitaciones-conocidas)
- [9. Compilación desde el código fuente](#9-compilación-desde-el-código-fuente)
- [10. Pruebas](#10-pruebas)
- [11. Estructura del proyecto](#11-estructura-del-proyecto)
- [12. Preguntas frecuentes](#12-preguntas-frecuentes)
- [13. Licencia y agradecimientos](#13-licencia-y-agradecimientos)

---

## 1. Descripción general de funciones

| Categoría | Capacidad |
| --- | --- |
| Tipos de panel | SSpanel, NewV2board / V2board / Xboard, PMpanel, Proxypanel, V2RaySocks, GoV2Panel, BunPanel |
| Protocolos de nodo | VMess, VLESS (incluido el flow `xtls-rprx-vision`), Trojan, Shadowsocks (incluido el multiusuario 2022), Shadowsocks-Plugin (inbound doble), dokodemo-door |
| Transportes | tcp, ws/websocket, http/h2, grpc, quic, httpupgrade, splithttp, mkcp / domainsocket (reenviados tal cual) |
| Seguridad | TLS (archivos de certificado / ACME), REALITY (configuración local o enviada por el panel), `rejectUnknownSni`, fallback (VLESS/Trojan), ProxyProtocol, sniffing |
| Certificados | `none` / `file` / `http` (HTTP-01) / `dns` (DNS-01: Cloudflare, Alibaba Cloud alidns, hook exec externo); renovación automática cada 30 días |
| Gestión de usuarios | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`, alta/baja incremental |
| Contabilidad de tráfico | Lectura mediante gRPC `StatsService.GetStats`, puesta a cero (`reset=true`) tras un envío correcto |
| Dispositivos en línea | Recuento por ventana deslizante basado en el registro de accesos + límite local / global (Redis) de dispositivos |
| Limitación de velocidad | min(velocidad del nodo, velocidad del usuario); token bucket; autómata de limitación automática (WarnTimes / LimitSpeed / LimitDuration) |
| Reglas de auditoría | Reglas del panel + `rulelist` local; coincidencia de destinos en el registro de accesos; envío mediante `ReportIllegal` |
| Recarga en caliente | Sondeo de mtime cada 1 s + debounce de 3 s, detener la instancia anterior y reiniciar |
| Línea de comandos | `xrayr [-c config] [--xray bin]`, `xrayr version`, `xrayr x25519 [-i key]` |
| Script de operación | Instalación / actualización / desinstalación / arranque-parada / estado / registros / autoarranque / versión / autoactualización del script con un comando (systemd, con repliegue a SysV init) |

---

## 2. Plataformas compatibles y descargas

Los binarios precompilados se publican en la página de [Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
(no en GitHub Packages):

| Plataforma | Arquitectura | Archivo |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

Al empujar una etiqueta `v*` se activa [`.github/workflows/release.yml`](../../.github/workflows/release.yml), que compila
y publica los archivos anteriores en los runners nativos de cada plataforma.

> XrayR-rs no integra xray-core. El script de instalación de Linux descarga e instala xray-core automáticamente; en
> Windows / macOS descarga tú mismo [Xray-core](https://github.com/XTLS/Xray-core/releases) v1.8.20 o superior e
> indícalo con `--xray`.

---

## 3. Instalación con un solo comando (Linux)

Pensada para hosts Linux (systemd, con repliegue a SysV init). **No apta para Docker**:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

O con wget:

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

Al ejecutarse entra en el menú de gestión; elegir `1. 安装 XrayR` (instalar) realiza automáticamente:

1. descarga e instalación de `xrayr` (prefiere el binario precompilado del Release de GitHub y, si falla, compila desde
   el código fuente);
2. instalación de xray-core en `/usr/local/bin/xray`;
3. escritura de la configuración predeterminada en `/etc/XrayR/` (los archivos existentes nunca se sobrescriben);
4. registro y arranque del servicio `xrayr` (unidad systemd o `/etc/init.d/xrayr`) y activación del autoarranque;
5. guardado del script de mantenimiento en `/usr/local/XrayR/install.sh` y creación del comando
   `/usr/local/bin/xrayr` (después, escribir `xrayr` abre el menú).

Antes de instalar, el script muestra los kernels disponibles: `1) Xray-core` (predeterminado, completo) o `2) X-Rust` (núcleo Rust opcional, [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) ≥ 0.1.1; misma API gRPC, estadísticas de tráfico y registro de accesos que Xray-core). En modo no interactivo usa `--kernel xrust` o `KERNEL=xrust`; luego se cambia desde el menú `11. Cambiar kernel` o con `xrayr switch-kernel`.

Menú (la salida del script está en chino):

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

Ubicaciones instaladas:

| Elemento | Ruta |
| --- | --- |
| Programa | `/usr/local/XrayR/xrayr` |
| Configuración | `/etc/XrayR/config.yml` |
| xray-core | `/usr/local/bin/xray` |
| Nombre del servicio | `xrayr` |
| Script de mantenimiento | `/usr/local/XrayR/install.sh` |
| Comando de entrada | `/usr/local/bin/xrayr` (escribe `xrayr` para abrir el menú de gestión) |

Tras instalar, edita `/etc/XrayR/config.yml` y rellena como mínimo `ApiHost` / `ApiKey` / `NodeID` / `NodeType` de
`Nodes[].ApiConfig`. Al guardar, XrayR recarga en caliente automáticamente (unos 3 segundos); reiniciar también
funciona.

Terminada la instalación, escribe `xrayr` y pulsa Intro para volver a abrir el menú de gestión (el script de
instalación crea el comando `/usr/local/bin/xrayr`):

```bash
xrayr                 # abrir el menú de gestión
xrayr status          # equivale a bash install.sh status
xrayr restart         # equivale a bash install.sh restart
xrayr version         # mostrar la versión
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray   # ejecutar el binario real en primer plano
xrayr x25519          # generar un par de claves REALITY (se pasa al binario real)
```

Reglas de reenvío del comando: sin argumentos → menú de gestión; `-c` / `--config` / `x25519` / `-V` / `--version` →
el binario real `/usr/local/XrayR/xrayr`; cualquier otro argumento → subcomando del script de gestión. La
desinstalación elimina también este comando (solo si lo generó este script).

---

## 4. Comandos del script de gestión

Tras la instalación, `xrayr <comando>` sustituye a `bash install.sh <comando>` (equivalente a
`bash /usr/local/XrayR/install.sh <comando>`):

```bash
xrayr                             # menú interactivo (equivale a bash install.sh)
xrayr config                      # editar la configuración (/etc/XrayR/config.yml)
xrayr install                     # instalar
xrayr update                      # actualizar el binario xrayr (conserva la configuración)
xrayr uninstall                   # desinstalar (conserva /etc/XrayR por defecto; --purge también lo elimina)
xrayr start|stop|restart
xrayr status
xrayr log                         # seguir los registros (journalctl con systemd, si no tail /var/log/xrayr.log)
xrayr enable|disable              # activar / desactivar el autoarranque
xrayr version
xrayr upgrade-script              # actualizar el script de mantenimiento desde la rama main (y refrescar el comando xrayr)
xrayr switch-kernel               # cambiar el kernel (Xray-core / X-Rust)
```

Variables de entorno opcionales:

| Variable | Descripción |
| --- | --- |
| `XRAYR_BIN` | Ruta a un binario xrayr local (equivale a `--local <path>`) |
| `XRAY_BIN` | Ruta a xray-core (por defecto `/usr/local/bin/xray`) |
| `XRAY_VERSION` | Versión de xray-core (por defecto `1.8.20`) |
| `XRAYR_ASSET` | Sustituye el sufijo del archivo del Release (por defecto según la arquitectura: `amd64` / `arm64` / `armv7`) |

Orden de resolución del binario: `XRAYR_BIN` → `target/release/xrayr` dentro del repositorio → archivo del Release
`xrayr-linux-{amd64,arm64,armv7}` → compilación desde el código fuente (instala automáticamente la cadena de
herramientas de Rust).

---

## 5. Despliegue manual

### 5.1 Preparar xray-core

Se necesita un ejecutable `xray` (en Windows, `xray.exe`) de **Xray-core v1.8.20 o superior**:

- en el `PATH`; o
- indicado con `--xray /path/to/xray`; o
- apuntado por la variable de entorno `XRAY_BIN=/path/to/xray`.

También se puede usar [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust): `--xray /usr/local/bin/x-rust` o `XRAY_BIN=/usr/local/bin/x-rust` (se detecta por el nombre del binario; `XRAYR_KERNEL=xray|xrust` lo fuerza). X-Rust ≥ 0.1.1 también expone la API gRPC, estadísticas y un registro de accesos en formato Xray: la configuración mantiene `api`/`stats`/`policy`/`log.access`/`log.error`, los usuarios se añaden/quitan por gRPC y el tráfico se lee por usuario. La lista inicial sigue escribiéndose en `config.json` porque X-Rust exige al menos un cliente por inbound al arrancar. PROXY protocol, ofuscación de cabecera HTTP sobre TCP, `xver` de REALITY, Shadowsocks-Plugin y Shadowsocks multiusuario no AEAD/SS2022 se rechazan al generar la configuración; el enrutamiento conserva solo reglas domain/ip/port/network/inboundTag y se omite `sniffing`.

### 5.2 Configuración

```bash
cp config/config.yml.example config/config.yml
# ajusta ApiHost / ApiKey / NodeID / NodeType / ControllerConfig según necesites
```

`config.yml` es totalmente compatible con XrayR 0.9.4 original (claves sin distinguir mayúsculas y minúsculas,
conversión débil de escalares). Consulta el ejemplo [`config/config.yml.example`](../../config/config.yml.example).

### 5.3 Ejecución

```bash
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

Tras el arranque, **en el directorio del archivo de configuración** se generan / usan:

| Archivo | Descripción |
| --- | --- |
| `config.json` | Configuración completa de xray-core generada a partir de la información del nodo (se reescribe en cada cambio de nodo) |
| `access.log` | Registro de accesos predeterminado cuando `Log.AccessPath` está vacío (las IP en línea / la auditoría dependen de él) |
| `cert/` | Cuenta ACME y certificados (`cert/accounts/*.json`, `cert/certificates/<domain>.crt/.key`) |

Variables de entorno habituales:

| Variable | Propósito |
| --- | --- |
| `XRAY_BIN` | Ruta del binario xray (`--xray` tiene prioridad) |
| `RUST_LOG` | Filtro de registros (sigue a `Log.Level` si no se define: debug / info / warning / error) |
| `ACME_DIRECTORY_URL` | Sustituye la URL del directorio ACME (Let's Encrypt producción por defecto; puede apuntar a staging) |
| `ACME_HTTP_BIND` | Dirección de escucha del desafío HTTP-01, por defecto `0.0.0.0:80` |
| `DNS_HOOK` | Comando ejecutado con `Provider: exec`: `<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | Se establecen automáticamente al directorio de configuración y se pasan al proceso hijo de xray |

### 5.4 Línea de comandos

```bash
xrayr version                    # imprime: XrayR 0.9.5 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # generar un par de claves REALITY
xrayr x25519 -i <clave privada base64url>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray
```

### 5.5 Docker

El repositorio incluye un [`Dockerfile`](../../Dockerfile) (dos etapas: compilación `rust:1.83-bookworm` → ejecución
`debian:bookworm-slim`, descarga xray-core 1.8.20 automáticamente, punto de entrada
`xrayr -c /etc/XrayR/config.yml`). El script de gestión `install.sh` está pensado para el host y no para Docker.

### 5.6 Xboard

[Xboard](https://github.com/cedar2025/Xboard) reutiliza los puntos de conexión `UniProxy` de V2board
(`/api/v1/server/UniProxy/config`, `/user`, `/push`). Pon `PanelType` en `Xboard` o `V2board` — ambos usan el mismo
cliente:

```yaml
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "https://tu-dominio-del-panel"
      ApiKey: "Xboard admin → Ajustes del sistema → Server token"   # admin_setting('server_token')
      NodeID: 12            # ID del nodo de Xboard (el code del nodo también sirve)
      NodeType: Vless       # Vmess / Vless / Trojan / Shadowsocks
      EnableVless: false    # innecesario con NodeType: Vless; NodeType: V2ray + EnableVless: true también funciona
      VlessFlow: "xtls-rprx-vision"
```

Comportamiento de campos de Xboard ya compatible:

- los objetos no definidos en la configuración del nodo llegan como `null` o `[]` (p. ej. `networkSettings`,
  `tls_settings`, `routes`) y se tratan como valores nulos;
- un `network` igual a `null` se trata como `tcp`; `network: xhttp` se asigna a `splithttp` de xray-core 1.8.x;
- se leen ambas grafías de los parámetros de transporte: `networkSettings` (camelCase, usada por Xboard para todos
  los protocolos) y `network_settings` (snake_case, V2board ≥ 1.7 para VLESS); `serviceName` / `service_name` son
  alias;
- `networkSettings.host` sobrescribe `headers.Host` en ws / httpupgrade / splithttp, y h2 usa directamente
  `path` + `host`;
- `networkSettings.acceptProxyProtocol` activa PROXY protocol por nodo (combinado con OR con
  `ControllerConfig.EnableProxyProtocol`);
- `tls_settings` contiene directamente los parámetros REALITY (`server_name` / `server_port` / `private_key` /
  `short_id`, sin `dest` ni `xver`); un `server_port` vacío cae a `443`;
- `users[].device_limit`: se usa el límite por usuario del panel cuando `ApiConfig.DeviceLimit` es 0; un valor local
  distinto de 0 tiene prioridad;
- `routes[].match` (array) alimenta las reglas de auditoría `block` y las rutas `dns`; `action_value` puede estar
  vacío.

Todavía no compatible (igual que la versión Go; nada de esto impide el arranque de nodos
VMess/VLESS/Trojan/Shadowsocks):

- los tipos de nodo de Xboard Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive;
- `multiplex`, `utls`, `ech`, `custom_outbounds`, `custom_routes`, `cert_config` a nivel de nodo (usa `CertConfig`
  local para los certificados);
- `plugin` / `plugin_opts` SIP003 de Shadowsocks (Xboard ya no envía `obfs` / `obfs_settings`);
- los envíos a `alivelist` / `alive` / `status` (el estado en línea del nodo se sigue refrescando con `touchNode` en
  cada petición `/user`; el número de dispositivos proviene del registro de accesos local).

---

## 6. Referencia de configuración

La referencia completa de campos está en [`config/config.yml.example`](../../config/config.yml.example) y `src/config.rs`. Campos comunes de
primer nivel:

| Campo | Tipo | Valor por defecto | Descripción |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | Nivel de registro de xray: `none/error/warning/info/debug` |
| `Log.AccessPath` | string | vacío | Ruta del registro de accesos; si está vacío, `<directorio de config>/access.log` |
| `Log.ErrorPath` | string | vacío | Ruta del registro de errores de xray (stdout si está vacío) |
| `DnsConfigPath` | string | vacío | JSON de DNS personalizado (p. ej. `dns.json`) |
| `RouteConfigPath` | string | vacío | JSON de enrutamiento personalizado (p. ej. `route.json`) |
| `InboundConfigPath` | string | vacío | Array JSON de inbounds personalizados (p. ej. `custom_inbound.json`) |
| `OutboundConfigPath` | string | vacío | Array JSON de outbounds personalizados (p. ej. `custom_outbound.json`) |
| `ConnectionConfig.*` | number | 4/30/2/4/64 | Se escribe en `policy.levels."0"` de xray |
| `Nodes[]` | list | — | Lista de nodos |

Campos comunes de `Nodes[]`:

| Campo | Descripción |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `Xboard` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | URL del panel, clave, ID del nodo, tipo de nodo (`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`) |
| `ApiConfig.Timeout` | Tiempo de espera de las peticiones en segundos (0 → 5 s), 3 reintentos |
| `ApiConfig.EnableVless` / `VlessFlow` | Activa VLESS y su flow (p. ej. `xtls-rprx-vision`) |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | Límite local de velocidad (Mbps) / límite local de dispositivos; > 0 sobrescribe el panel |
| `ApiConfig.RuleListPath` | Archivo local de reglas de auditoría (una regex por línea, id=-1) |
| `ControllerConfig.ListenIP` / `SendIP` | IP de escucha del inbound / `sendThrough` del outbound (por defecto `0.0.0.0`) |
| `ControllerConfig.UpdatePeriodic` | Periodo de supervisión en segundos, por defecto 60 |
| `ControllerConfig.CertConfig` | Modo de certificado y proveedor DNS-01 (`CertMode` / `CertDomain` / `Provider` / `DNSEnv`, etc.) |

---

## 7. Arquitectura y flujo de datos

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
  API HTTP del panel ◄───►│ api/  7 clientes de panel (ETag/304, reintentos, envío de reglas/tráfico/en línea/ilegal) │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  tareas periódicas por nodo:                       │
                    │   node_monitor (sincronización nodo/usuarios)  user_monitor (estado/tráfico/en línea/ilegal) │
                    │   cert_monitor (renovación ACME)                                     │
                    │ runtime/App  orquestación, generación de config, recarga, reinicio de xray │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    └───────┬───────────────────────────────▲────────────────────────────┘
                            │ escribe config.json, lanza    │ gRPC 127.0.0.1:<api_port>
                            │ `xray run -c config.json`      │ HandlerService.AlterInbound(Add/RemoveUser)
                            ▼                               │ StatsService.GetStats / LoggerService
                    ┌───────────────┐                       │
                    │  xray-core    │───────────────────────┘
                    │ (proceso ext.)│
                    └───────┬───────┘
                            │ escribe access.log
                            ▼
              common/accesslog  tail + análisis (src_ip / dest / inbound / email)
                            │ difusión
              ┌─────────────┴──────────────┐
              ▼                            ▼
        limiter IP en línea/límite de dispositivos   rule coincidencia de reglas de auditoría
              │                            │
              └──── resultados agregados y enviados por controller.user_monitor ────┘
```

- **Generación de configuración**: al arrancar se fusionan `Log`, `api` (`HandlerService`/`StatsService`/`LoggerService`),
  `stats`, `policy`, `dns`, `inbounds`, `outbounds`, `routing` en `config.json`, y luego
  `xray run -c config.json` arranca xray. La etiqueta del inbound coincide con `buildNodeTag()` de Go:
  `{NodeType}_{ListenIP}_{Port}`.
- **Gestión dinámica de usuarios**: altas y bajas mediante `AlterInbound` + `AddUserOperation` /
  `RemoveUserOperation`; el email del usuario siempre es `{inboundTag}|{email}|{uid}` y los contadores de tráfico se
  llaman `user>>>{email}>>>traffic>>>uplink|downlink`.
- **Registro de accesos**: siempre se genera; `common/accesslog.rs` lo lee desde el final (sondeo cada 200 ms, gestiona
  truncado y rotación), analiza las líneas `accepted` para obtener `src_ip`, `tcp|udp:host:port`, etiqueta de
  inbound/outbound y `email`, y los difunde al limiter y al gestor de reglas.
- **Correspondencia de módulos**: `api/*` ↔ 7 clientes de panel, `panel/panel.go` ↔ `src/runtime.rs`,
  `common/limiter` ↔ `src/common/limiter.rs` + `redis_mini.rs`, `common/mylego` ↔ `src/cert/*`,
  `app/mydispatcher` se sustituye por `src/common/accesslog.rs` + limiter/reglas.

---

## 8. Diferencias con la versión Go original y limitaciones conocidas

| Elemento | Versión Go | Versión Rust |
| --- | --- | --- |
| xray-core | integrado (con mydispatcher personalizado) | proceso `xray` externo + gRPC local |
| Cambio de configuración del nodo | alta/baja en caliente de inbounds en el proceso | reconstruir `config.json` y reiniciar xray, volver a registrar todos los usuarios (las conexiones existentes se cortan una vez) |
| Límite por usuario / rechazo por dispositivos / bloqueo por regla en el plano de datos | aplicado directamente en el dispatcher | decisión y contabilidad completas en el plano de control, **el plano de datos no descarta ni bloquea nada** (usa `tc`/`nftables` o soporte del panel) |
| Certificado TLS-ALPN-01 (`CertMode: tls`) | soportado por lego | no implementado, devuelve un error claro — usa `http`/`dns`/`file` |
| Proveedores DNS-01 | todos los de lego | `cloudflare`, `alidns`/`aliyun`, `exec`/`manual` (`DNS_HOOK`) |
| Semántica de las IP en línea | se reinicia tras cada envío | ventana deslizante (`2×UpdatePeriodic`, al menos 60 s) |
| Límite global de dispositivos | permite deviceLimit+1 IP | rechaza una nueva IP cuando `len(ipMap) >= deviceLimit` (límite corregido) |
| Dependencias | Go modules | algunos crates fijados a versiones exactas para compilar sin compilador de C (ver `Cargo.toml`) |
| Objetos del panel enviados como `null` / `[]` (Xboard, paneles PHP) | `encoding/json` los ignora silenciosamente | se deserializan como valores nulos; ya no falla el arranque con `invalid type: null` |
| Grafía de las claves de transporte VLESS | solo `network_settings` con `EnableVless` | gana la grafía que contiene datos, por lo que el `networkSettings` de Xboard funciona |
| `device_limit` por usuario del panel (Xboard) | sin usar (TODO) | efectivo cuando `ApiConfig.DeviceLimit` es 0 |
| Núcleo opcional X-Rust | no compatible | se elige con `--xray .../x-rust` o `--kernel xrust` (requiere X-Rust ≥ 0.1.1): VMess, VLESS (con Vision/REALITY), Trojan, Shadowsocks (incl. SS2022) sobre tcp/ws/httpupgrade/grpc/h2/xhttp/mkcp/quic + TLS/REALITY; API gRPC, estadísticas y registro de accesos como Xray-core; usuarios iniciales escritos en `config.json`; sigue sin sniffing, enrutamiento geosite/geoip, PROXY protocol, ofuscación de cabecera TCP, SS-Plugin ni SS multiusuario no AEAD |

---

## 9. Compilación desde el código fuente

Requisitos: Rust stable (edition 2021, se recomienda 1.80+).

```bash
cd xrayr-rs
cargo build --release
# resultado: target/release/xrayr (xrayr.exe en Windows)
```

Notas:

- El cliente HTTP usa `reqwest` + `native-tls` (schannel en Windows, sin compilador de C; las compilaciones de Linux
  necesitan `pkg-config` y `libssl-dev`; macOS usa el framework Security).
- `Cargo.toml` fija las versiones exactas de `tokio`, `reqwest`, `clap`, `native-tls`, etc. para evitar la dependencia
  `raw-dylib` de `windows-sys >= 0.60` / `windows-link` de las herramientas MinGW; con estos fijados,
  `cargo build` funciona en la cadena de herramientas Windows GNU sin compilador de C.
- ACME, x25519, la firma P-256 y la generación de CSR están implementados íntegramente en Rust (`p256`,
  `x25519-dalek`, `sha2`, `hmac`, `x509-parser`).
- Los archivos multiplataforma se compilan con `--locked`; el archivo de bloqueo es [`Cargo.lock`](../../Cargo.lock).

---

## 10. Pruebas

```bash
# Pruebas unitarias (configuración, 7 analizadores de panel, construcción de inbound/outbound/usuarios,
# generación de la config de xray, análisis del registro de accesos, limiter, reglas, CSR/DER, helpers ACME, ...)
cargo test

# Pruebas de ida y vuelta del cliente gRPC (servidor gRPC simulado h2 integrado, valida las tramas AlterInbound/GetStats/RestartLogger)
cargo test --test grpc_roundtrip

# Prueba de humo de extremo a extremo: panel SSpanel simulado + fake-xray (implementa la API gRPC y escribe el registro de accesos) + App real
cargo test --features test-utils --test runtime_smoke -- --nocapture
```

`fake-xray` (`src/bin/fake_xray.rs`) solo se compila con la feature `test-utils` y nunca entra en el binario de
release. Resultado actual: **62 pruebas unitarias + 2 pruebas de integración gRPC + 1 prueba de humo de extremo a
extremo, todas superadas**.
La prueba de extremo a extremo cubre: obtención de nodo/usuarios → generación de `config.json` → arranque de xray →
`AddUser` por gRPC → lectura/envío/puesta a cero del tráfico → análisis del registro de accesos → envío de IP en
línea → envío de coincidencias de reglas de auditoría.

---

## 11. Estructura del proyecto

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── LICENSE                     # MPL-2.0
├── README.md                   # chino simplificado
├── docs/readme/                # README.en.md / README.fr.md / README.it.md / README.de.md / README.es.md
├── install.sh                  # script de gestión para Linux
├── .github/workflows/release.yml
├── config/                     # configuración de ejemplo (idéntica a release/config original, con geoip.dat/geosite.dat)
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI, registro, bucle de recarga en caliente
│   ├── lib.rs
│   ├── config.rs               # modelo de configuración, análisis sin distinguir mayúsculas, valores por defecto
│   ├── runtime.rs              # App: orquestación, ciclo de vida de xray, difusión de eventos de acceso, recarga
│   ├── api/                    # clientes de API de panel (7 implementaciones + mod.rs)
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / gestión de procesos
│   ├── service/controller.rs   # supervisión y envío de nodo/usuarios/certificados
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod (CertManager)
└── tests/
    ├── grpc_roundtrip.rs
    └── runtime_smoke.rs
```

---

## 12. Preguntas frecuentes

**P: ¿Por qué hay que proporcionar xray-core por separado?**
R: La versión Rust usa una arquitectura de núcleo externo y no integra xray-core. El script de instalación con un solo
comando de Linux lo descarga automáticamente; en otras plataformas proporciona `xray` v1.8.20 o superior e indícalo
con `--xray` o `XRAY_BIN`.

**P: Configuré límites de velocidad / límites de dispositivos / reglas de auditoría, ¿por qué no surten efecto en el
plano de datos?**
R: El xray-core estándar no admite el dispatcher personalizado de la versión Go (limitación por usuario y rechazo a
nivel de conexión). La versión Rust decide, contabiliza y envía todo en el plano de control, pero no descarta paquetes
ni corta conexiones. Para aplicarlo de verdad, trata las IP de origen con `tc`/`nftables` en el servidor o confía en
que el panel desconecte al usuario.

**P: ¿Se cortan las conexiones cuando cambia la información del nodo?**
R: Sí, brevemente. Ante un cambio de nodo, la versión Rust reconstruye `config.json`, reinicia xray y luego vuelve a
registrar todos los usuarios del nodo. Es la principal diferencia con el intercambio en caliente dentro del proceso de
la versión Go.

**P: ¿Se puede usar `install.sh` dentro de Docker?**
R: No. El script está pensado para el host (systemd / SysV init). Para contenedores usa el `Dockerfile` o escribe tu
propia orquestación.

**P: ¿Por qué no hay una página Packages para el release?**
R: Este proyecto publica binarios en Releases, no en GitHub Packages (imágenes de contenedor / registros de paquetes).

**P: ¿Por qué `CertMode: tls` (TLS-ALPN-01) devuelve un error?**
R: TLS-ALPN-01 no está implementado con dependencias puras de Rust; usa en su lugar el modo `http`, `dns` o `file`.

---

## 13. Licencia y agradecimientos

- Publicado bajo la [Mozilla Public License 2.0](../../LICENSE).
- El diseño, la estructura de configuración y el comportamiento se basan en [XrayR](https://git.ftpd.top/subgate/XrayR)
  (Go, 0.9.4).
- El plano de datos depende de [Xray-core](https://github.com/XTLS/Xray-core) (v1.8.20 o superior).
