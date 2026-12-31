<p align="center">
  <img src="l3ap.svg" alt="l3ap" width="100%">
</p>

<p align="center">
  <a href="CMakeLists.txt"><img src="https://img.shields.io/badge/core-C%2B%2B17%20%2B%20Go-18181a?style=flat-square" alt="C++17 + Go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-18181a?style=flat-square" alt="MIT License"></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/crxwov/l3ap/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
</p>

`l3ap/2` — многоуровневый анти-ТСПУ транспорт с нативным C++17-ядром и боевым Go-носителем (`go/`). снаружи маскируется под обычный `HTTP/3` (`ALPN: h3`, UDP) и `HTTP/2` (`ALPN: h2`, `uTLS` Chrome TLS 1.3 с нарезкой `ClientHello` на мелкие рекорды), а всё неавторизованное или повторённое байт-в-байт уходит на живой HTTPS decoy-сайт.

> **без сказок про «полный антидетект»**: наблюдатель на маршруте всё равно видит IP/ASN назначения, UDP или TCP, объём и тайминги. задача `l3ap/2` — убрать тривиальные маркеры протокола, пережить активное зондирование, резаный UDP, зависания после ~16 КБ и блокировки прямого IP.

### архитектура v1.2

```mermaid
flowchart LR
    A["клиент (SOCKS5 TCP+UDP / l3aplib)"] -->|"Tier 0: direct-h3 (hop-порты)"| G["DecoyGate (HKDF + HMAC + replay)"]
    A -.->|"Tier 1: direct-h2 (uTLS Chrome + frag)"| G
    A -.->|"Tier 2: cascade-h2 (400ms Happy-Eyeballs)"| G
    A -.->|"Tier 3: whitelist-split (CDN GET+POST)"| G
    G -->|"валидный __Host-sid"| T["туннель + 256 КБ хвост TCP-докачки"]
    G -->|"чужой запрос / повтор"| D["живой HTTPS origin"]
```

- **4-уровневая лестница «машинист» (`go/internal/client/ladder.go`)**: `direct-h3` -> `direct-h2` -> `cascade-h2` -> `whitelist-split` с Happy-Eyeballs гонкой (`400 мс`). если прямой IP или UDP отваливается, соединение автоматически уходит на каскад или CDN-safe `split` и закрепляет победивший уровень.
- **нарезка и маскировка (`go/internal/frag/`)**: `uTLS` Chrome TLS 1.3 (`HelloChrome_Auto`) поверх нарезки `ClientHello` на валидные `0x16` рекорды (`24..48` Б с джиттером `1..4 мс`), рандомный `InitialPacketSize` (`1200..1350` Б по RFC 9000), живые заголовки Chrome (ноль `Go-http-client`), вариативные чанки в первых `32 КБ` стрима (`0.00%` лишних заголовков) и рандомные `12..44 KiB` чанки в `split`.
- **CDN-safe `split` (`Lane 2`)**: `GET` стрим вниз + `6` параллельных `POST`-чанков вверх с `syncBuf` reorder-буфером — работает через Cloudflare, nginx и буферизующие прокси.
- **крипто-привязка и антиповторы (`decoy.cpp` / `go/internal/auth/`)**: `HKDF-SHA256` + `HMAC-SHA256` cookie `__Host-sid` (`strict` base64url), constant-time проверка, окно `±30 с`, кэш повторов (Go: до `262144` записей), sliding-window на `64` эпохи для параллельных потоков.
- **UDP, port hopping и ограниченная TCP-докачка**:
  - `ModeUDPRelay` (`0x05`) + RFC 1928 `SOCKS5 UDP ASSOCIATE` + `EnableDatagrams: true` + `200 мс` write deadline
  - `hop_ports` на сервере + `PortHopper` на клиенте (ротация при сбое без `iptables`)
  - `ModeTCPProxyResumable` (`0x08`) + `ModeResume` (`0x07`) восстанавливают чтение вниз на резервной полосе; автоматический TCP-путь включает это только на `LaneH3` при `LaneMode == "auto"`. Новый клиент отдельно предлагает `L3AP-Resume-Ack: v1`, подтверждает ACK0 и отправляет cumulative ACK только для байтов, возвращённых приложению. Сервер удерживает до `256 KiB` неподтверждённых байт и останавливает чтение целевого TCP, пока не освободится окно.
  - Если начальный ответ не содержит `L3AP-Resume-Ack: v1` (старый сервер или потерянный capability header), клиент остаётся в legacy-режиме; сервер, который вошёл в candidate, сам переключается на legacy через `10 с`. Явный результат ACK0 `legacy` тоже оставляет legacy-поведение. Потерянный или неполный результат ACK0 повторяется с тем же offset; если клиент не подтвердит результат за `8 с`, он завершает открытие с ошибкой. Legacy resume остаётся best effort: при вытеснении данных повтор со смещением вне хвоста получит `416`.
  - ACK/backpressure защищают только downstream. Upstream writer остаётся в исходном двунаправленном запросе и не replay-ится при миграции, поэтому это не гарантия бесшовного full-duplex TCP. Сервер держит до `256` resume-сессий и закрывает отсоединённый TCP-сеанс через `15 с`.
  - `512 KiB` EWMA `ProbeAndSelectLane` + фоновый `StartMonitor` и `TriggerReprobe()` при смене сети (`Wi-Fi <-> LTE`)
- **встраивание в `deytt./connect`**: [go/pkg/l3aplib](go/pkg/l3aplib/lib.go) (`StartWithProtector`, RFC 1929 auth SOCKS5, `ProtectFD` для Android `VpnService`, счётчики трафика).

### полевые замеры (Россия -> Финляндия, `fl-vpn:18443`)

живой HTTPS decoy (`200 OK`, валидный LE-сертификат, `Server: nginx`, `Alt-Svc: h3=":18443"`), `probes: 8/8 ok` (полное совпадение с origin и отказ повторам), зона `64k` пройдена везде, `loss: 0/30`:

| сеть | режим | `h3` (down / up / multi) | `h2` (down / up / multi) | `split` (down / up / multi) |
|---|---|---:|---:|---:|
| **МТС LTE** (`v1.1`, `frag=true`) | hop-порты | `57.37 / 11.65 / 78.54 Мбит/с` | `65.20 / 11.86 / 69.34 Мбит/с` | `51.74 / 9.59 / 58.03 Мбит/с` |
| **МТС LTE** (`v1.2`, `frag=true`) | рандом `split` + EWMA | `11.76 / 7.00 / 17.07 Мбит/с` | `59.14 / 4.85 / 58.29 Мбит/с` | `60.97 / 9.33 / 56.03 Мбит/с` |
| **Windows / домашний ISP** (`frag=true`) | auto-lane `512 KiB` | `5.52 / 7.20 / 7.42 Мбит/с` | `65.36 / 12.49 / 75.28 Мбит/с` | — |

на домашнем провайдере `auto-lane 512 KiB` сам поймал UDP-шейпер (`h3=1472.7ms` vs `h2=525.1ms`) и ушёл на `h2` (`loc=FI`). на МТС LTE после пайплайна аплоад в `split` вырос с `2.69` до `9.59 Мбит/с` (`3.6x`).

### сборка и запуск

**Go-носитель (`go/`):**

```sh
cd go
go test -v -count=1 ./...
go build -o l3ap ./cmd/l3ap

# генерация PSK
./l3ap gen-psk

# сервер (config.json с listen_port, tunnel_path, psk_hex, cert_path, key_path, decoy_upstream, hop_ports)
./l3ap server --config /etc/l3ap/config.json

# клиент с 4-уровневой лестницей и авторизованным SOCKS5 (секреты через env)
L3AP_PSK=<hex> ./l3ap client \
  --server host:18443 --sni host \
  --hop-ports 18443,18450,18451,18452,18453 \
  --cascade cascade-host:18443 --cascade-sni cascade-host \
  --whitelist cdn-host:443 --whitelist-sni cdn-host \
  --lane auto --frag=true --socks 127.0.0.1:10808

# полевой бенчмарк (active probes + RTT/jitter + 64k + down/up/multi на h3, h2, split)
L3AP_PSK=<hex> ./l3ap bench --server host:18443 --sni host --hop-ports 18443,18450,18451 --frag=true
```

**C++17-ядро (Linux):**

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp test_core.cpp -o test_core
./test_core
g++ -std=c++17 -O2 -shared -fPIC -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -o libl3ap.so
```

### что дальше

- оценка `apernet/quic-go` (Brutal / BBR CC) для стабильного `h3` при `5–15%` потерь на LTE
- полевой A/B прогон `l3ap/2` против `Hysteria 2`, `TrustTunnel` и `VLESS+REALITY` на одной сети
- подключение `L3apProxyBackend` к переключателю маршрутов в UI `deytt./connect`

[спецификация](SPEC.md) · [план](ROADMAP.md) · [исследования](lab/INDEX.md) · [обзор протоколов](research/index.md) · [выкладка](deploy/DEPLOY.md) · [MIT](LICENSE)
