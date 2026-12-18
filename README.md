<p align="center">
  <img src="l3ap.svg" alt="l3ap" width="100%">
</p>

<p align="center">
  <a href="CMakeLists.txt"><img src="https://img.shields.io/badge/core-C%2B%2B17-18181a?style=flat-square" alt="C++17"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-18181a?style=flat-square" alt="MIT License"></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/crxwov/l3ap/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
</p>

`l3ap/2` — независимое от несущего транспорта ядро на C++17 для работы на сетях с потерями, фильтрацией UDP и зависаниями соединений после ~16 КБ. снаружи работает стандартная обложка `HTTP/3` (`ALPN: h3`, UDP) с тёплым резервом `HTTP/2` (`ALPN: h2`, TLS 1.3/TCP) и проксированием всех неавторизованных запросов на живой HTTP-сайт.

> **без сказок про «полный антидетект»**: наблюдатель на маршруте всё равно видит IP/ASN назначения, UDP или TCP, объём, направления и тайминги. задача `l3ap/2` — убрать тривиальные маркеры протокола, не светить лишние внутренние TCP-рукопожатия и ACK, переживать активные пробы и бесшовно мигрировать при обрывах и залипаниях.

### архитектура

```mermaid
flowchart LR
    A["клиент (Split-L4 + UDP + L3 fallback)"] -->|"sticky · lane 0 (h3/UDP)"| G["DecoyGate (HMAC + replay + epoch)"]
    A -.->|"тёплый резерв · lane 1 (h2/TCP)"| G
    A -.->|"фриз >16 КБ → миграция"| G
    G -->|"валидный __Host-sid"| T["ядро l3ap/2 (64 КБ буфер докачки)"]
    G -->|"любой чужой запрос / повтор"| D["живой HTTP origin"]
```

- **вместо открытого `ALPN: l3ap/1`**: в QUIC Initial виден только `h3`, без упоминаний `l3ap` ([test_h3_h2_e2e.py](lab/v2/test_h3_h2_e2e.py) расшифровывает Initial по RFC 9001 §5.2).
- **крипто-привязка полос и антиповторы** ([crypto.cpp](crypto.cpp), [decoy.cpp](decoy.cpp)): `HKDF-SHA256` + `HMAC-SHA256` cookie `__Host-sid`, постоянное время проверки MAC, окно `±30 с`, кэш повторов (`1024` записи), строго растущий `epoch`, защита от отражённого `PATH_BIND` и отравления окна `ctrl_high_`.
- **sticky + тёплый резерв вместо `next % lanes` и двойного ARQ**: данные идут ровно по одной активной полосе, ядро учитывает `cwnd`/`srtt`/`mtu` от внешнего транспорта, надёжный SACK ARQ работает только для мелких управляющих кадров.
- **Split-L4 в приоритете, L3 в запасе**: стримы с буфером докачки 64 КБ, UDP датаграммами без повторов, L3 fallback до 1500 Б (2 фрагмента, таймаут 250 мс) и `clamp_tcp_mss()` по RFC 1624.
- **двойной хелсчек и детектор фриза на 16 КБ**: стадия 1 проверяет рукопожатие и `PATH_BIND`, стадия 2 гонит `BulkProbe >= 36 КБ`. при залипании после ~16 КБ полоса уходит в backoff (`Stalled16K`), а сессия мигрирует на тёплый `h2` и досылает потерянный хвост.

### локальный E2E и честный A/B стенд

локалхост `h3` + `h2` + живой origin ([test_h3_h2_e2e.py](lab/v2/test_h3_h2_e2e.py)):

- `INITIAL_AUDIT`: `alpn=['h3']`, `dgram_sizes=[1200, 1200]`, ноль байт `l3ap` в открытом Initial.
- активные пробы и повторы: `9/9` отклонённых запросов (`GET /`, `GET /api/v1/sync`, `CONNECT` без/с битым/с чужим/с повторённым cookie) получили байт-в-байт ответ origin.
- инъекция фриза после 16 КБ на `h3`: ядро засекло `Stalled16K`, переключилось на полосу `1` (`h2`) за `1266 мс` и доставило `20000/20000` байт без потерь.

[bench_ab.py](lab/v2/bench_ab.py) на 600 записанных сессиях из [profiles.jsonl](lab/privacy/profiles.jsonl) (одинаковое чанкование 1100 Б, +36 Б номинально на QUIC+UDP, наблюдатель видит только длины, число пакетов и развороты):

| вариант | перерасход байт | fam AUC | TPR@1% | FPR | mix AUC | пакетов/сессию |
|---|---:|---:|---:|---:|---:|---:|
| `null_control` | `+0.00%` | `0.5000` | `0.0167` | `0.0167` | `0.5000` | `63.36` |
| `l3ap2_split_h3stream` | `+0.00%` | `0.5000` | `0.0167` | `0.0167` | `0.5000` | `63.36` |
| `l3ap2_split_dgram_off` | `+1.52%` | `1.0000` | `1.0000` | `0.0167` | `1.0000` | `63.36` |
| `l3ap2_split_bucket` | `+5.66%` | `1.0000` | `1.0000` | `0.0167` | `1.0000` | `63.36` |
| `connect_ip_l3` | `+7.07%` | `0.9998` | `1.0000` | `0.0333` | `1.0000` | `92.66` |

даже постоянный 16-байтный заголовок поверх `StreamData`-датаграмм и дискретный бакет-паддинг палятся на `AUC = 1.0000`. поэтому бакеты выключены по умолчанию, а Split-L4 идёт прямо в нативных `h3`/`h2` `STREAM`. строка `l3ap2_split_h3stream` совпадает с `null_control` по построению (нулевой оверхед на длинах без вложенного TLS и таймингов), а на ~60 тестовых парах порог `1% FPR` не разрешается (`1/60 = 0.0167`). в режиме нативных `STREAM` главная работа ядра — машина состояний полос, управляющий ARQ, двойной хелсчек и миграция между полосами/IP (подробнее в [lab/tls-audit/README.md](lab/tls-audit/README.md)).

### прогон на Linux с `netem`

удалённый VPS в Польше (Ubuntu 24.04.4, Python 3.12, `glibc 2.39`, loopback `lo` + `tc netem`, [bench_live.py](lab/v2/bench_live.py)):

| профиль | h3 hs | h2 hs | h3 bulk 36К | h2 bulk 36К | h3 stream 64К | h2 stream 64К | ping h3 / h2 | пробы и повтор |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `lo_clean` | `11.9 мс` | `3.3 мс` | `22.8 мс` | `24.5 мс` | `22.6 мс` (`46.37 Мбит/с`) | `5.8 мс` (`179.92 Мбит/с`) | `0.6 / 0.5 мс` | ok / ok |
| `netem_fixed` (45±8 мс, 1%) | `198.1 мс` | `183.0 мс` | `808.1 мс` | `93.6 мс` | `2171.5 мс` (`0.48 Мбит/с`) | `179.5 мс` (`5.84 Мбит/с`) | `91.0 / 92.6 мс` | ok / ok |
| `netem_lte` (75±20 мс, 3%, reorder 2%) | `323.1 мс` | `1219.8 мс` | `null` | `419.7 мс` | `3398.4 мс` (`0.31 Мбит/с`) | `297.6 мс` (`3.52 Мбит/с`) | `164.8 / 171.7 мс` | ok / ok |
| `netem_lte_paced` (после pacing + дедуп) | `179.7 мс` | `306.1 мс` | `859.2 мс` | `350.0 мс` | `3373.6 мс` (`0.31 Мбит/с`) | `279.4 мс` (`3.75 Мбит/с`) | `158.7 / 169.2 мс` | ok / ok |

две честные находки из `netem_lte`:
- при 3% потерь user-space `aioquic` проседает до `0.31 Мбит/с` против `3.75 Мбит/с` у ядерного TCP в `h2`. для прода несущий стек должен быть нативным (`Cronet`/`net/` или C++), а не `aioquic`.
- после вынесения `BulkProbe` в per-lane состояние с pacing (`6` чанков / `5 мс`, `can_send_bytes` и дедуп смещений) проба на 36 КБ прошла за `859.2 мс` (одиночный прогон; до правки было `null`), но при более высоких потерях ненадёжная датаграмма всё равно может недосчитаться чанка, поэтому `h2` остаётся страховкой.

внешний прогон с Windows до тестового порта `18443` не прошёл: и UDP, и TCP на `18443` фильтруются выше `nftables` самой VM. сами сервисы `l3ap-server` и `l3ap-decoy` крутятся изолированно и откатываются одной командой `/opt/l3ap/deploy/rollback.sh`.

### сборка и проверки

Linux (`g++` или CMake):

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp test_core.cpp -o test_core
./test_core
g++ -std=c++17 -O2 -shared -fPIC -Wall -Wextra -Wpedantic -Werror crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -o libl3ap.so
python3 -m pip install -r lab/requirements.txt
python3 -B lab/check.py
L3AP_LIB="$PWD/libl3ap.so" python3 -B lab/v2/test_h3_h2_e2e.py
```

Windows (Zig 0.14.1, включая кросс-компиляцию `libl3ap.so` для `x86_64-linux-gnu`):

```sh
zig c++ -std=c++17 -O2 -Wall -Wextra -Wpedantic crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp test_core.cpp -lbcrypt -o test_core.exe
./test_core.exe
zig c++ -std=c++17 -O2 -shared -Wall -Wextra -Wpedantic crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -lbcrypt -o lab_bridge.dll
zig c++ -std=c++17 -O2 -shared -fPIC -Wall -Wextra -Wpedantic -target x86_64-linux-gnu.2.35 crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -o libl3ap.so
```

через CMake доступны цели `l3ap`, `test_core` и `lab_bridge` (`cmake -S . -B build -DBUILD_TESTING=ON`). выкладка на изолированный порт описана в [deploy/DEPLOY.md](deploy/DEPLOY.md).

### что ещё не готово

- клиентская терминация TCP (`lwIP`/`smoltcp`) поверх OS TUN / `VpnService` / `Wintun`
- замена тестового `aioquic`/`OpenSSL` слоя на нативный `h3`/`h2` стек (`Cronet`/`net/` или C++ QUIC)
- полевой A/B прогон по нескольким провайдерам РФ (провод и LTE) против `CONNECT-IP`, `TrustTunnel` и `VLESS+REALITY` (рукопожатие, тело `>32 КБ`, полный сеанс, активное сканирование)

[спецификация](SPEC.md) · [план](ROADMAP.md) · [исследования](lab/INDEX.md) · [обзор протоколов](research/index.md) · [выкладка](deploy/DEPLOY.md) · [MIT](LICENSE)
