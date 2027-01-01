<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/l3ap-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="l3ap.svg">
    <img src="l3ap.svg" alt="l3ap/2 — anti-DPI транспорт на Go и C++17" width="100%">
  </picture>
</p>

<p align="center">
  <a href="CMakeLists.txt"><img src="https://img.shields.io/badge/core-C%2B%2B17%20%2B%20Go-18181a?style=flat-square" alt="C++17 + Go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-18181a?style=flat-square" alt="GPL-3.0"></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/crxwov/l3ap/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
  <a href="https://github.com/crxwov/deytt.connect"><img src="https://img.shields.io/badge/client-deytt.%2Fconnect-18181a?style=flat-square" alt="deytt./connect"></a>
</p>

<p align="center">
  <sub>многоуровневый anti-dpi транспорт на <strong>go</strong> и <strong>c++17</strong>: <code>http/3</code> (<code>quic</code>), <code>http/2</code> (<code>utls</code> + fragment), cdn-safe <code>split</code>, <code>socks5</code> tcp+udp, decoy-прокси, фильтр исходящих ip и отзыв ключей. используется в <a href="https://github.com/crxwov/deytt.connect">deytt./connect</a> на android и windows.</sub>
</p>

<p align="center">
  <a href="#архитектура"><img src="assets/nav-arch.svg" alt="архитектура l3ap/2" width="144" height="45"></a>
  <a href="#серверная-безопасность"><img src="assets/nav-security.svg" alt="серверная безопасность l3ap/2" width="152" height="45"></a>
  <a href="#полевые-замеры"><img src="assets/nav-bench.svg" alt="полевые замеры l3ap/2" width="118" height="45"></a>
  <a href="#сборка-и-запуск"><img src="assets/nav-build.svg" alt="сборка и запуск l3ap/2" width="114" height="45"></a>
</p>

<p align="center">
  <img src="assets/card-threat.svg" alt="без сказок про полный антидетект: наблюдатель видит ip/asn, транспорт и тайминги; задача l3ap/2 убрать тривиальные маркеры и пережить резаный udp, залипания 16 кб, потерю пакетов и активное зондирование" width="648" height="82">
</p>

<h2 align="center">что внутри</h2>

<p align="center">
  <img src="assets/card-ladder.svg" alt="4-уровневая лестница маршрутов с happy-eyeballs 400 мс: direct-h3, direct-h2, cascade-h2, whitelist-split" width="320" height="112">
  <img src="assets/card-security.svg" alt="серверная защита: outbound ip фильтр после dns, мульти-ключи multi-key, отзыв устройств revoke, живой https decoy-прокси" width="320" height="112">
</p>
<p align="center">
  <img src="assets/card-resume.svg" alt="докачка tcp и udp relay: согласованный ack v1 с окном 256 KiB и backpressure, port hopping без iptables" width="320" height="112">
  <img src="assets/card-embed.svg" alt="боевой стек: go-носитель, c++17-ядро, библиотека l3aplib для android и windows, socks5 tcp и udp" width="320" height="112">
</p>

<h2 align="center">архитектура</h2>

<p align="center">
  <img src="assets/arch-diagram.svg" alt="схема архитектуры l3ap/2: клиент socks5 и l3aplib через лестницу direct-h3, direct-h2, cascade-h2 и split попадает в DecoyGate (hkdf, hmac, replay), валидные запросы идут через OutboundPolicy в tcp, udp и ack v1, чужие и повторы уходят на живой https origin" width="100%">
</p>

<p align="center">
  <img src="assets/card-arch-ewma.svg" alt="выбор полосы и ewma: проба 512 KiB с гистерезисом, короткий eof не считается stalled16k, udp relay без 16k stall-таймера" width="212" height="118">
  <img src="assets/card-arch-frag.svg" alt="нарезка и cdn-safe split: utls chrome с фрагментацией clienthello 24..48 б, get + 6 параллельных post для cdn, случайный initial packet 1200..1350 б" width="212" height="118">
  <img src="assets/card-arch-socks.svg" alt="живые счётчики трафика: countingWriter в socks5 для открытых tcp и обеих сторон udp, серверный SubjectStats по credID" width="212" height="118">
</p>

<h2 align="center">серверная безопасность</h2>

<p align="center">
  <img src="assets/card-sec-outbound.svg" alt="фильтр исходящих адресов outbound.go: dns-разрешение с проверкой ip и unmap ipv4-mapped ipv6, блокировка loopback, private, link-local, multicast, iana спец-диапазонов и своих интерфейсных ip в tcp, udp, resumable tcp и split" width="320" height="114">
  <img src="assets/card-sec-auth.svg" alt="мульти-ключи и отзыв устройств auth.go: отдельный psk на каждое устройство, constant-time проверка, привязка credID к сессии и мгновенная отмена активных стримов при revoke" width="320" height="114">
</p>
<p align="center">
  <img src="assets/card-sec-decoy.svg" alt="decoy-прокси и защита от повторов: hkdf-sha256 и hmac-sha256 cookie __Host-sid, окно 30 секунд, кэш антиповторов 262144 записей, перенаправление неавторизованных запросов на живой https origin" width="320" height="114">
  <img src="assets/card-sec-resume.svg" alt="безопасная tcp-докачка: набор соединения привязан к r.Context(), окно ack v1 256 KiB с backpressure, возврат io.ErrUnexpectedEOF при недоборе известной длины" width="320" height="114">
</p>

<h2 align="center">полевые замеры</h2>

<p align="center">
  <img src="assets/bench-chart.svg" alt="полевые замеры скорости fl-vpn:18443: мтс lte v1.1 h3 57.4 h2 65.2 split 51.7 мбит/с, мтс lte v1.2 h3 11.8 h2 59.1 split 61.0 мбит/с, домашний isp h3 5.5 h2 65.4 мбит/с" width="680" height="246">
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
  <a href="SPEC.md"><img src="assets/card-spec.svg" alt="спецификация l3ap/2: архитектура, кадры и политика исходящих адресов" width="320" height="88"></a>
  <a href="deploy/DEPLOY.md"><img src="assets/card-deploy.svg" alt="выкладка l3ap-server: systemd, config.json и безопасный откат" width="320" height="88"></a>
</p>
<p align="center">
  <a href="LICENSE"><img src="assets/card-license.svg" alt="лицензия GNU GPL-3.0-or-later" width="320" height="88"></a>
  <a href="https://github.com/crxwov/deytt.connect"><img src="assets/card-connect.svg" alt="deytt./connect — android и windows клиент с поддержкой l3ap/2" width="320" height="88"></a>
</p>

<p align="center">
  <sub><a href="lab/INDEX.md">исследования</a> · <a href="research/index.md">обзор протоколов</a> · <a href="LICENSE">GPL-3.0</a></sub>
</p>
