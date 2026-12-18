# выкладка изолированного тест-стенда l3ap/2

пакет рассчитан на отдельный тестовый порт (`18443/tcp` и `18443/udp`), чтобы не задеть рабочий VPN (`:443`, `:8443`, `nginx`, `xray`, `hysteria`).

## что уже собрано

- `libl3ap.so` для `x86_64-linux-gnu` собирается прямо через Zig 0.14.1 (`zig c++ -std=c++17 -O2 -shared -fPIC -target x86_64-linux-gnu crypto.cpp decoy.cpp l3ap.cpp tun_linux.cpp lab_bridge.cpp -o libl3ap.so`)
- `transport/l3ap_node.py` поднимает `h3` (UDP) + `h2` (TLS/TCP) и проксирует всё неавторизованное на живой HTTP-источник (`decoy_upstream_host:decoy_upstream_port`)

## порядок запуска на тестовой ноде

1. поднять или указать существующий живой локальный HTTP-сайт на `127.0.0.1:8080` (не заглушку, а реальное приложение или зеркало)
2. выпустить валидный TLS-сертификат на тестовый домен/поддомен (self-signed годится только для локальной проверки)
3. перенести каталог `l3ap` и `libl3ap.so` на выбранный тестовый VPS, запустить:
   ```sh
   sudo bash deploy/install.sh /path/to/libl3ap.so /path/to/fullchain.pem /path/to/privkey.pem
   ```
4. проверить `/etc/l3ap/config.json` (не светить `psk_hex` в гите и логах), открыть только тестовый порт `18443/tcp` и `18443/udp`
5. запустить и проверить:
   ```sh
   sudo systemctl enable --now l3ap-server
   sudo bash deploy/verify.sh 18443 127.0.0.1
   ```
6. откат:
   ```sh
   sudo bash deploy/rollback.sh
   ```

## честные ограничения до прода

- `l3ap_node.py` использует `aioquic` + `OpenSSL`, это стенд для полевых замеров и проверки живого прокси-прикрытия, не имитация Chrome `JA4Q` / `GREASE`
- для боевого клиента следующей фазой нужен либо внешний стек Chromium (`Cronet`/`net/`), либо нативный `h3` + `h2` транспорт с прямой передачей Split-L4 на `STREAM` без 16-байтного заголовка (см. `lab/v2/ab_results.json`)
- прозрачная клиентская терминация TCP (`lwIP`/`smoltcp` поверх OS TUN) ещё не подключена
- прежде чем включать в основной клиент, нужен честный полевой A/B прогон с `CONNECT-IP`, `TrustTunnel` и `VLESS+REALITY` на проводе и LTE (рукопожатие, прохождение `>32KB`, полный сеанс, активное сканирование)
