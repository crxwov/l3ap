# выкладка `l3ap-server` (Go)

боевой сервер работает как статический бинарь `/opt/l3ap/l3ap-server` под `systemd` (`l3ap-server.service`) с конфигом `/etc/l3ap/config.json`.

## сборка бинаря

```sh
cd go
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o l3ap-server-linux-amd64 ./cmd/l3ap
```

## структура `/etc/l3ap/config.json`

```json
{
  "listen_host": "0.0.0.0",
  "listen_port": 18443,
  "tunnel_path": "/api/v1/sync",
  "psk_hex": "<64 hex chars>",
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

- не коммитьте `config.json`, `psk_hex`, `credentials` и приватные ключи в git
- исходящие обращения к loopback, private, link-local, multicast, адресам локальных интерфейсов и спец-диапазонам IANA заблокированы по умолчанию; `allowed_outbound_cidrs` включать только для явных изолированных профилей/тестов
- если заданы `credentials`, рекомендуется выдавать отдельный ключ на каждое устройство

## обновление бинаря на ноде (с откатом)

```sh
scp l3ap-server-linux-amd64 <host>:/opt/l3ap/l3ap-server.new
ssh <host> '
  set -e
  cp -a /opt/l3ap/l3ap-server /opt/l3ap/l3ap-server.bak
  chmod 755 /opt/l3ap/l3ap-server.new
  mv /opt/l3ap/l3ap-server.new /opt/l3ap/l3ap-server
  if ! systemctl restart l3ap-server.service || ! sleep 2 || ! systemctl is-active --quiet l3ap-server.service; then
    mv /opt/l3ap/l3ap-server.bak /opt/l3ap/l3ap-server
    systemctl restart l3ap-server.service
    journalctl -u l3ap-server.service -n 20 --no-pager
    exit 1
  fi
  systemctl is-active l3ap-server.service
  journalctl -u l3ap-server.service -n 5 --no-pager
'
```

## проверка и ограничения

- убедитесь, что `l3ap-server.service` в статусе `active`, а `decoy_upstream` отдаёт валидный ответ живого сайта
- `l3ap/2` не заменяет сетевую изоляцию самого хоста: дополнительно ограничивайте доступ процесса к внутренним сервисам на уровне firewall
