<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/l3ap-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="l3ap.svg">
    <img src="l3ap.svg" alt="l3ap" width="100%">
  </picture>
</p>

<p align="center">
  <a href="CMakeLists.txt"><img src="https://img.shields.io/badge/core-C%2B%2B17%20%2B%20Go-18181a?style=flat-square" alt="C++17 + Go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-18181a?style=flat-square" alt="GPL-3.0"></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/crxwov/l3ap/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
  <a href="https://github.com/crxwov/deytt.connect"><img src="https://img.shields.io/badge/client-deytt.%2Fconnect-18181a?style=flat-square" alt="deytt./connect"></a>
</p>

<p align="center">
  <sub>многоуровневый транспорт с обложкой <code>HTTP/3</code> / <code>HTTP/2</code>, decoy-прокси, фильтром исходящих адресов и отзывом ключей</sub>
</p>

<p align="center">
  <a href="#архитектура"><img src="assets/nav-arch.svg" alt="архитектура" width="144" height="45"></a>
  <a href="#серверная-безопасность"><img src="assets/nav-security.svg" alt="безопасность" width="152" height="45"></a>
  <a href="#полевые-замеры"><img src="assets/nav-bench.svg" alt="замеры" width="118" height="45"></a>
  <a href="#сборка-и-запуск"><img src="assets/nav-build.svg" alt="сборка" width="114" height="45"></a>
</p>

<p align="center">
  <sub>боевой go-носитель (<code>go/</code>) и c++17-ядро. без сказок про «полный антидетект»: наблюдатель всё равно видит ip/asn, транспорт и тайминги — задача убрать тривиальные маркеры и пережить резаный udp, залипания ~16 кб и активное зондирование.</sub>
</p>

<h2 align="center">что внутри</h2>

<p align="center">
  <img src="assets/card-ladder.svg" alt="4-уровневая лестница: direct-h3, direct-h2, cascade-h2, split" width="320" height="112">
  <img src="assets/card-security.svg" alt="серверная защита: outbound ip, multi-key, revoke, decoy" width="320" height="112">
</p>
<p align="center">
  <img src="assets/card-resume.svg" alt="докачка и udp: ack v1, 256 KiB, udp relay, hop ports" width="320" height="112">
  <img src="assets/card-embed.svg" alt="боевой стек: go, c++17, l3aplib, socks5" width="320" height="112">
</p>

<h2 align="center">архитектура</h2>

<p align="center">
  <img src="assets/arch-diagram.svg" alt="архитектура l3ap/2" width="100%">
</p>

- **выбор полосы и EWMA**: `512 KiB` проба, гистерезис по EWMA, короткий EOF не помечается как `Stalled16K`, таймер залипания не рвёт молчащий `ModeUDPRelay`.
- **нарезка и `split`**: `uTLS` поверх нарезки `ClientHello` (`24..48` Б), случайный `InitialPacketSize` (`1200..1350` Б), `GET` вниз + `6` параллельных `POST` вверх для CDN.
- **живые счётчики**: `countingWriter` в SOCKS5 для открытых TCP и обеих сторон UDP + серверный `SubjectStats(credID)`.

<h2 align="center">серверная безопасность</h2>

- **фильтр исходящих адресов (`outbound.go`)**: проверка конечных IP после DNS и `Unmap()` для IPv4-mapped IPv6; блокировка loopback, private, link-local, multicast, своих интерфейсных адресов и спец-диапазонов IANA. TCP подключается к уже проверенному IP-литералу без повторного DNS.
- **мульти-ключи и отзыв (`auth.go`)**: отдельный `id`, `account_id`, `psk_hex` на устройство при обратной совместимости с одиночным `psk_hex`. constant-time проверка, привязка `credID` к `SessionID`, мгновенная отмена активных стримов и resumable-сессий при отзыве.
- **антиповторы и decoy**: `HKDF-SHA256` + `HMAC-SHA256` cookie `__Host-sid`, окно `±30 с`, кэш повторов до `262144` записей, всё чужое прозрачно уходит на живой HTTPS origin.

<h2 align="center">полевые замеры</h2>

<p align="center">
  <img src="assets/bench-chart.svg" alt="полевые замеры fl-vpn:18443" width="680" height="246">
</p>

<details>
<summary>полная таблица замеров (down / up / multi, Мбит/с)</summary>

<br>

| сеть | режим | `h3` | `h2` | `split` |
|---|---|---:|---:|---:|
| **МТС LTE** (`v1.1`, `frag=true`) | hop-порты | `57.37 / 11.65 / 78.54` | `65.20 / 11.86 / 69.34` | `51.74 / 9.59 / 58.03` |
| **МТС LTE** (`v1.2`, `frag=true`) | рандом `split` + EWMA | `11.76 / 7.00 / 17.07` | `59.14 / 4.85 / 58.29` | `60.97 / 9.33 / 56.03` |
| **домашний ISP** (`frag=true`) | auto-lane `512 KiB` | `5.52 / 7.20 / 7.42` | `65.36 / 12.49 / 75.28` | — |

</details>

<h2 align="center">сборка и запуск</h2>

```sh
cd go
go test -race -count=1 ./...
go build -trimpath -ldflags="-s -w" -o l3ap-server ./cmd/l3ap

# генерация PSK и запуск сервера
./l3ap-server gen-psk
./l3ap-server server --config /etc/l3ap/config.json

# клиент с 4-уровневой лестницей
L3AP_PSK=<hex> ./l3ap-server client \
  --server host:18443 --sni host \
  --hop-ports 18443,18450,18451,18452 \
  --cascade cascade-host:18443 --cascade-sni cascade-host \
  --whitelist cdn-host:443 --whitelist-sni cdn-host \
  --lane auto --frag=true --socks 127.0.0.1:10808
```

<details>
<summary>пример <code>config.json</code></summary>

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

</details>

<details>
<summary>сборка C++17-ядра (Linux) и бенчмарк</summary>

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp test_core.cpp -o test_core
./test_core
g++ -std=c++17 -O2 -shared -fPIC -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -o libl3ap.so

L3AP_PSK=<hex> ./l3ap-server bench --server host:18443 --sni host --hop-ports 18443,18450,18451 --frag=true
```

</details>

<h2 align="center">документация и лицензия</h2>

<p align="center">
  <a href="SPEC.md"><img src="assets/card-spec.svg" alt="спецификация" width="320" height="88"></a>
  <a href="deploy/DEPLOY.md"><img src="assets/card-deploy.svg" alt="выкладка на сервер" width="320" height="88"></a>
</p>
<p align="center">
  <a href="LICENSE"><img src="assets/card-license.svg" alt="gnu gpl-3.0-or-later" width="320" height="88"></a>
  <a href="https://github.com/crxwov/deytt.connect"><img src="assets/card-connect.svg" alt="deytt./connect" width="320" height="88"></a>
</p>

<p align="center">
  <sub><a href="lab/INDEX.md">исследования</a> · <a href="research/index.md">обзор протоколов</a> · <a href="LICENSE">GPL-3.0</a></sub>
</p>
