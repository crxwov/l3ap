# l3ap/2 / спецификация

актуальная спецификация боевого Go-протокола (`go/`), январь 2027 года.

> **примечание про C++17-ядро**: файлы `l3ap.cpp`, `crypto.cpp`, `decoy.cpp` в корне репозитория — это отдельная референс-/лабораторная реализация. боевые бинарники Go (`go/`) не используют cgo и не линкуются с C++-ядром.

## от чего отказались

- от открытого `ALPN: l3ap/1` в QUIC Initial (читается по RFC 9001 §5.2 на первом пакете)
- от ручной подделки отпечатка Chrome в `BoringSSL + ngtcp2` (рассинхрон каждые ~6 недель)
- от round-robin `next % lanes` (переупорядочивает внутренний TCP и оставляет дыры в обоих путях)
- от двойного ARQ поверх всех IP-пакетов (конфликтует с `cwnd` и `RFC 9002` внешнего стека)
- от дискретных корзин паддинга по умолчанию (`+5.66%` трафика и `AUC = 1.0000` в `lab/v2/ab_results.json`)

## модель угроз

наблюдатель на маршруте всегда видит IP/ASN назначения, UDP или TCP, длины, направления, интервалы и объём. `l3ap/2` не обещает «полный антидетект» — задача убрать тривиальные маркеры протокола, пережить активное зондирование, резаный UDP, залипания после ~16 КБ и блокировки прямых адресов.

## архитектура Go-носителя (`go/`)

1. **несущая обложка**:
   - HTTP/3 (`ALPN: h3`) поверх `quic-go` с встроенным BBRv1 (ранний сброс темпа при росте RTT, BBRv2-подобный `ProbeRTT` `0.5 * BDP` раз в 20 секунд)
   - резерв HTTP/2 (`ALPN: h2`) поверх TLS 1.3/TCP (`uTLS` + нарезка `ClientHello`, на сервере `TCP_NOTSENT_LOWAT = 16384`)
   - **удалённая настройка (`Tuning`)**: сервер может передавать через подписку JSON-блок `tuning` (окна QUIC/H2, буферы, `h2_max_frame_kb`, `preferred_profile`, `disable_profiles`, веса скоринга); значения безопасно ограничиваются на клиенте
2. **активное прикрытие**: всё, что не прошло `auth.Gate.InspectWithSubject` (метод, `tunnel_path`, длина и валидность cookie `__Host-sid`, constant-time HMAC и кэш антиповторов), проксируется на живой HTTP-источник (`decoy_upstream`). мусорные запросы без корректного метода, пути или длины cookie отсекаются до вычисления HMAC.
3. **аутентификация, мульти-ключи и часы (`go/internal/auth/auth.go`)**:
   - шифрование транспорта и forward secrecy обеспечивает TLS 1.3
   - `HKDF-SHA256` из 32-байтного `PSK` выводит `token_key` и `mask_key`
   - cookie `__Host-sid` (66 символов base64url = 49 байт): `nonce(8) || masked(session_id(16) + lane(1) + epoch(4) + ts_sec(4)) || HMAC-SHA256(token_key, nonce || masked)[0..16]`
   - допустимый рассинхрон часов `AuthSkewSec = 120` секунд (окно антиповтора `240` секунд, квота `MaxReplayPerCred = 16384` в мульти-ключевом режиме)
   - при non-200 ответе клиент читает HTTP-заголовок `Date` и автоматически корректирует смещение `clockOffsetSec`, если часы устройства ушли больше чем на 15 секунд
   - поддерживается список `credentials` (`id`, `account_id`, `psk_hex`) и совместимый одиночный `psk_hex`
   - `SIGHUP` вызывает `Server.ReloadConfig(cfg)`: безопасно перечитывает одиночный `psk_hex`, отказывается принимать пустой список, добавляет новые ключи, отзывает удалённые и ротирует ключи при смене `PSK` или `account_id` (с обрывом активных соединений старого ключа)
   - при указании `admin_listen` на loopback-адресе поднимается локальный HTTP-интерфейс: `GET /stats` и `POST /revoke?id=<credID>`
4. **политика исходящих назначений (`go/internal/server/outbound.go`)**:
   - проверяются конечные адреса после разрешения имени и `Unmap()` для IPv4-mapped IPv6
   - блокируются исходящий порт `25` (SMTP), `blocked_outbound_cidrs`, локальные интерфейсы, loopback, private, link-local, multicast, unspecified и спец-диапазоны IANA
   - при нескольких DNS-записях отказ хотя бы одной отклоняет всю цель; TCP подключается к уже проверенному IP-литералу
5. **выбор полосы и adaptive tuner (`go/internal/client/`)**:
   - режимы: `adaptive` (по умолчанию в Connect), `auto`, `h3`, `h2`, `split`
   - `adaptive` измеряет `echo` (unloaded RTT/jitter), `download` с параллельным `echo` (loaded RTT/jitter — выявление bufferbloat) и `upload`
   - `split` ограничен глобально `maxSplitSessions = 4096` и по ключу `maxSplitSessionsPerCred = 128`

## проводной формат Go-протокола v1

все потоковые запросы — `POST <tunnel_path>` (или `GET/POST <tunnel_path>?s=<id>&seq=<n>[&fin=1]` для `split`) с авторизационным cookie `__Host-sid`. первый байт тела POST-запроса (или `seq=0` в `split`) задаёт режим:

| режим | байт 0 | формат запроса после байта 0 | ответ сервера |
|---|---:|---|---|
| `ModeTCPProxy` | `0x01` | `[addr]` | `[status:1]` (`0x00` ок, `0x01` битый адрес, `0x02` ошибка dial), далее сырой TCP |
| `ModeDownload` | `0x02` | `[length:8 BE]` | поток случайных байт указанной длины (до `256 MiB`) |
| `ModeUpload` | `0x03` | сырые байты до EOF | `[bytes:8 BE][elapsed_us:8 BE]` |
| `ModeEcho` | `0x04` | повторяющиеся `[len:2 BE][payload]` | эхо тех же кадров |
| `ModeUDPRelay` | `0x05` | повторяющиеся `[addr][len:2 BE][payload]` | повторяющиеся `[addr][len:2 BE][payload]` |
| `ModeDownloadResumable` | `0x06` | `[length:8 BE]` | `[session_id:16]` + поток байт |
| `ModeResume` | `0x07` | `[session_id:16][offset:8 BE]` | продолжение потока с `offset` |
| `ModeTCPProxyResumable` | `0x08` | `[addr]` | `[session_id:16][status:1]` + поток (с `L3AP-Resume-Ack: v1`) |
| `ModeResumeAck` | `0x0A` | `[session_id:16][acked:8 BE]` | подтверждение получения (backpressure) |
| reserved (future v2+) | `0x80..0xFF` | зарезервировано для версионированных расширений | — |

### кодирование `[addr]`

| `atype` | байт 0 | структура |
|---|---:|---|
| `AddrIPv4` | `0x01` | `[ipv4:4][port:2 BE]` |
| `AddrDomain` | `0x03` | `[len:1][domain:len][port:2 BE]` |
| `AddrIPv6` | `0x04` | `[ipv6:16][port:2 BE]` |

### `split`-транспорт (через CDN)

- **downstream**: `GET <tunnel_path>?s=<hex_id>` (тело ответа — поток сервера)
- **upstream**: конкурентные `POST <tunnel_path>?s=<hex_id>&seq=<n>[&fin=1]`; сервер отвечает `204 No Content` или `429 Too Many Requests` (`Retry-After: 0`) при переполнении буфера
- **ограничение приватности**: TLS завершается на CDN, поэтому без дополнительного внутреннего AEAD-слоя прокси-провайдер CDN видит содержимое `split`-сессии

## открытые задачи

- внутренний AEAD-слой для `split` через недоверенный CDN
- подсказка `key_id` в cookie для ускорения проверки на тысячах ключей
- независимые полевые A/B замеры отпечатка против `Hysteria 2`, `TrustTunnel` и `VLESS+REALITY` (включая `HTTP/2 SETTINGS` и QUIC-отпечаток)
