<p align="center">
  <img src="l3ap.svg" alt="l3ap" width="100%">
</p>

<p align="center">
  <a href="CMakeLists.txt"><img src="https://img.shields.io/badge/core-C%2B%2B17%20%2B%20Go-18181a?style=flat-square" alt="C++17 + Go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-18181a?style=flat-square" alt="MIT License"></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/crxwov/l3ap/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
  <a href="https://github.com/crxwov/deytt.connect"><img src="https://img.shields.io/badge/client-deytt.%2Fconnect-18181a?style=flat-square" alt="deytt./connect"></a>
</p>

<p align="center">
  <sub>многоуровневый транспорт с обложкой <code>HTTP/3</code> / <code>HTTP/2</code>, активным decoy-прокси, защитой исходящих адресов и отзывом ключей по устройствам</sub><br>
  <a href="#архитектура">архитектура</a> · <a href="#возможности">возможности</a> · <a href="#серверная-безопасность">безопасность</a> · <a href="#сборка-и-запуск">сборка</a> · <a href="#полевые-замеры">замеры</a> · <a href="SPEC.md">спецификация</a>
</p>

---

**l3ap/2** — боевой Go-носитель (`go/`) и нативное C++17-ядро, уже встроенные в [deytt./connect](https://github.com/crxwov/deytt.connect) (Android + Windows) и развёрнутые на нодах. снаружи выглядит как обычный `HTTP/3` (`ALPN: h3`, UDP) или `HTTP/2` (`ALPN: h2`, `uTLS` с нарезкой `ClientHello`), а всё неавторизованное или повторённое прозрачно уходит на живой HTTPS decoy-сайт.

> **честно про угрозы**: наблюдатель на маршруте всё равно видит IP/ASN назначения, UDP/TCP, размеры пакетов и тайминги. задача `l3ap/2` — убрать очевидные сигнатуры, пережить активное зондирование, резаный UDP, залипания после ~16 КБ и блокировки прямых адресов.

## архитектура

```mermaid
flowchart LR
    C["клиент (SOCKS5 TCP+UDP / l3aplib)"] -->|"Tier 0: direct-h3 (hop-порты)"| G["DecoyGate (HKDF + HMAC + replay)"]
    C -.->|"Tier 1: direct-h2 (uTLS + frag)"| G
    C -.->|"Tier 2: cascade-h2 (400ms race)"| G
    C -.->|"Tier 3: whitelist-split (GET+POST)"| G
    G -->|"валидный __Host-sid"| P["OutboundPolicy + туннель"]
    G -->|"чужой запрос / повтор"| D["живой HTTPS origin"]
    P -->|"разрешённый публичный IP"| T["цель (TCP / UDP / resume-ACK)"]
```

## возможности

| слой | что внутри |
|---|---|
| **лестница маршрутов** | `direct-h3` → `direct-h2` → `cascade-h2` → `whitelist-split` с Happy-Eyeballs гонкой (`400 мс`), уважает `LaneMode` и `PickLane()` |
| **выбор полосы и EWMA** | `512 KiB` проба, гистерезис по EWMA, мгновенный короткий EOF больше не помечается как `Stalled16K`, таймер залипания не рвёт молчащий `ModeUDPRelay` |
| **нарезка и заголовки** | `uTLS` Chrome 133 поверх нарезки `ClientHello` на валидные `0x16` рекорды (`24..48` Б), случайный `InitialPacketSize` (`1200..1350` Б), случайные `12..44 KiB` чанки в `split` |
| **CDN-safe split** | `GET` стрим вниз + `6` параллельных `POST`-чанков вверх с reorder-буфером — работает через буферизующие прокси и CDN |
| **TCP-докачка (ACK v1)** | `ModeTCPProxyResumable` (`0x08`) + `ModeResume` (`0x07`) + `L3AP-Resume-Ack: v1`: окно `256 KiB` вниз с backpressure, отмена набора по `r.Context()`, честный `io.ErrUnexpectedEOF` при недоборе известной длины |
| **UDP и port hopping** | `ModeUDPRelay` (`0x05`), RFC 1928 `SOCKS5 UDP ASSOCIATE`, `hop_ports` + `PortHopper` при сбоях без `iptables` |
| **учёт трафика** | живые счётчики `countingWriter` в SOCKS5 для открытых TCP и обеих сторон UDP + серверный `SubjectStats(credID)` |
| **встраивание** | `go/pkg/l3aplib` (`StartWithProtector`, `ProtectFD` для Android `VpnService`, RFC 1929 auth SOCKS5) |

## серверная безопасность

- **фильтр исходящих назначений (`go/internal/server/outbound.go`)**: проверяются конечные IP после DNS (включая IPv4-mapped IPv6), блокируются loopback, private, link-local, multicast, unspecified, свои интерфейсные адреса и спец-диапазоны IANA (`100.64.0.0/10`, `192.0.2.0/24`, `198.18.0.0/15`, `2001:db8::/32` и др.), а также `blocked_outbound_cidrs`. TCP подключается к уже проверенному IP-литералу без повторного DNS. работает в TCP, resumable TCP, UDP и `split`.
- **мульти-ключи и отзыв (`go/internal/auth/auth.go`)**: поддержка `credentials` (отдельный `id`, `account_id`, `psk_hex` на устройство) при полной обратной совместимости с одиночным `psk_hex`. постоянное по времени сравнение ключей, привязка `credID` к `SessionID`, отзыв одного устройства мгновенно отменяет его активные стримы и resumable-сессии, не задевая остальные устройства аккаунта.
- **антиповторы и decoy**: `HKDF-SHA256` + `HMAC-SHA256` cookie `__Host-sid` (`strict` base64url), окно `±30 с`, кэш повторов до `262144` записей, скользящее окно `64` эпох.

## сборка и запуск

### Go-носитель (`go/`)

```sh
cd go
go test -race -count=1 ./...
go build -trimpath -ldflags="-s -w" -o l3ap-server ./cmd/l3ap

# генерация 32-байтного PSK
./l3ap-server gen-psk

# запуск сервера
./l3ap-server server --config /etc/l3ap/config.json
```

минимальный `config.json`:

```json
{
  "listen_host": "0.0.0.0",
  "listen_port": 18443,
  "tunnel_path": "/api/v1/sync",
  "psk_hex": "<64 hex chars or use credentials below>",
  "credentials": [
    { "id": "device-a1", "account_id": "acc-1", "psk_hex": "<64 hex chars>" }
  ],
  "blocked_outbound_cidrs": [],
  "cert_path": "/etc/l3ap/fullchain.pem",
  "key_path": "/etc/l3ap/privkey.pem",
  "decoy_upstream": "http://127.0.0.1:8080",
  "shape_streams": true,
  "hop_ports": [18450, 18451, 18452]
}
```

клиент с 4-уровневой лестницей и бенчмарк:

```sh
L3AP_PSK=<hex> ./l3ap-server client \
  --server host:18443 --sni host \
  --hop-ports 18443,18450,18451,18452 \
  --cascade cascade-host:18443 --cascade-sni cascade-host \
  --whitelist cdn-host:443 --whitelist-sni cdn-host \
  --lane auto --frag=true --socks 127.0.0.1:10808

L3AP_PSK=<hex> ./l3ap-server bench --server host:18443 --sni host --hop-ports 18443,18450,18451 --frag=true
```

### C++17-ядро (Linux)

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp test_core.cpp -o test_core
./test_core
g++ -std=c++17 -O2 -shared -fPIC -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -o libl3ap.so
```

## полевые замеры

Россия → Финляндия (`fl-vpn:18443`), живой HTTPS decoy (`200 OK`, валидный LE-сертификат, `Alt-Svc: h3=":18443"`), `probes: 8/8 ok`, зона `64k` пройдена, `loss: 0/30`:

| сеть | режим | `h3` (down / up / multi) | `h2` (down / up / multi) | `split` (down / up / multi) |
|---|---|---:|---:|---:|
| **МТС LTE** (`v1.1`, `frag=true`) | hop-порты | `57.37 / 11.65 / 78.54` | `65.20 / 11.86 / 69.34` | `51.74 / 9.59 / 58.03` |
| **МТС LTE** (`v1.2`, `frag=true`) | рандом `split` + EWMA | `11.76 / 7.00 / 17.07` | `59.14 / 4.85 / 58.29` | `60.97 / 9.33 / 56.03` |
| **домашний ISP** (`frag=true`) | auto-lane `512 KiB` | `5.52 / 7.20 / 7.42` | `65.36 / 12.49 / 75.28` | — |

значения в Мбит/с. на домашнем провайдере `auto-lane 512 KiB` сам поймал UDP-шейпер и ушёл на `h2`. на МТС LTE пайплайн поднял аплоад в `split` с `2.69` до `9.59 Мбит/с` (`3.6×`).

## что дальше

- оценка `apernet/quic-go` (Brutal / BBR CC) для стабильного `h3` при `5–15%` потерь на LTE
- честный полевой A/B против `Hysteria 2`, `TrustTunnel` и `VLESS+REALITY` на независимых сетях и устройствах
- расширение полевых замеров заметности сеанса и ограничение фонового трафика на мобильных сетях

<p align="center">
  <a href="SPEC.md">спецификация</a> · <a href="deploy/DEPLOY.md">выкладка</a> · <a href="lab/INDEX.md">исследования</a> · <a href="research/index.md">обзор протоколов</a> · <a href="LICENSE">MIT</a>
</p>
