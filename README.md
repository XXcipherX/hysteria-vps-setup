# Hysteria 2 VPS Setup

[![CI](https://github.com/XXcipherX/hysteria-vps-setup/actions/workflows/ci.yml/badge.svg)](https://github.com/XXcipherX/hysteria-vps-setup/actions/workflows/ci.yml)

Интерактивный установщик Hysteria 2 для VPS с Docker-версиями `mtproto.zig`,
WDTT, CSQTT и CSQTT 2.5.0. Hysteria использует `443/udp`, общий сертификат MTProto Caddy и
создает готовые YAML и URI для подключения клиента.

## Возможности

- установка Docker Engine и Compose plugin при необходимости;
- использование и автоматическое обновление сертификата существующего MTProto Caddy;
- криптографически стойкий пароль, клиентский YAML и штатный `hysteria2://` URI;
- совместная работа MTProto на `443/tcp`, Hysteria на `443/udp`, WDTT на
  `56000/udp` и двух независимых экземпляров CSQTT на `46000/udp` и `46010/udp`;
- независимые опциональные шаги SSH hardening и nftables с автоматическим откатом;
- локальный список известных адресов сканирования с ограниченным логированием;
- профиль UDP/QUIC согласно специфике Hysteria 2;
- отдельный необязательный помощник установки ядра XanMod;
- резервные копии при повторной установке;
- диагностика конфигурации, контейнеров, DNS, портов и firewall;
- автоматические проверки Bash, YAML и nftables в GitHub Actions.

## Требования

- свежая VPS с Debian или Ubuntu, `apt` и `systemd`;
- права `root` или возможность использовать `sudo`;
- публичный IPv4 и/или IPv6;
- домен с A и/или AAAA-записью, направленной на VPS;
- запущенные контейнеры `mtproto-proxy`, `mtproto-mask-caddy`, `wdtt`, `csqtt` и `csqtt25`;
- доступные входящие порты:

  | Порт | Назначение |
  | --- | --- |
  | `80/tcp` | ACME HTTP-01 существующего MTProto Caddy |
  | `443/tcp` | MTProto/FakeTLS |
  | `443/udp` | Hysteria 2 |
  | `56000/udp` | WDTT |
  | `46000/udp` | CSQTT |
  | `46002/tcp` | CSQTT web-панель |
  | `46010/udp` | CSQTT 2.5.0 через Docker bridge (IPv4) |
  | SSH-порт | Администрирование сервера |

Если провайдер использует отдельный firewall или security group, откройте эти
порты до запуска установщика.

Порт `46012/tcp` остаётся на `127.0.0.1`. Не открывайте его в панели провайдера.
Внутренний порт WireGuard WDTT (`56001/udp`) также не требует внешнего доступа.
Для CSQTT 2.5.0 нужны локальный Docker Engine 28+, Compose, публичный IPv4,
`/dev/net/tun` и включённый IPv4 forwarding. Старый CSQTT уже включает forwarding.

## Быстрый старт

Сначала установите [MTProto с Caddy](https://github.com/XXcipherX/mtproto.zig),
[WDTT и исходный CSQTT](https://github.com/XXcipherX/vkturn-vps-setup).
Затем [установите CSQTT 2.5.0 отдельно](#отдельный-csqtt-250) с портами
`46010/udp` и `127.0.0.1:46012/tcp`. После этого запустите установщик Hysteria.

```bash
git clone --branch feat/mtproto-wdtt-csqtt-compat --single-branch \
  https://github.com/XXcipherX/hysteria-vps-setup.git
cd hysteria-vps-setup
sudo bash vps-setup.sh
```

Если Hysteria из этой ветки уже работает, после установки CSQTT 2.5.0
обновите правила из каталога `hysteria-vps-setup` командой
`sudo bash scripts/firewall.sh apply`. Повторный запуск `vps-setup.sh`
заменит пароль Hysteria.

Установщик Hysteria запросит:

1. домен из `[censorship].tls_domain` установленного MTProto;
2. настройку SSH security;
3. отдельное применение nftables firewall;
4. применение UDP/QUIC-профиля производительности.

После завершения импортируйте выведенный URI в клиент Hysteria 2 либо
используйте сохраненный клиентский YAML.

Скрипты читают номера портов из `/opt/vkturn-vps-setup/.env`,
`/opt/csqtt-docker/.env` и `/opt/csqtt25-docker/.env`. Для нестандартных
путей передайте порты явно скриптам Hysteria (включая `HVS_WDTT_WG_PORT`,
если изменён внутренний порт WireGuard). Пример для Hysteria:

```bash
sudo HVS_WDTT_PORT=56000 \
  HVS_CSQTT_PEER_PORT=46000 \
  HVS_CSQTT_WEB_PORT=46002 \
  bash vps-setup.sh
```

Выбранные порты сохраняются для диагностики и повторного применения firewall.
SSH нельзя переносить на TCP-порты обеих панелей CSQTT.

### Отдельный CSQTT 2.5.0

В каталоге [vkturn-vps-setup](https://github.com/XXcipherX/vkturn-vps-setup/blob/main/csqtt-2.5.0-docker-setup.sh)
запустите установщик из актуальной ветки `main`. При первой установке он
использует `46010/udp` и `127.0.0.1:46012/tcp`.

```bash
sudo bash csqtt-2.5.0-docker-setup.sh
```

Если CSQTT 2.5.0 уже установлен на портах `46000/udp` и `46002/tcp`,
повторный запуск их сохранит. Перед установкой CSQTT 2.1.9 на эти порты
[перенесите 2.5.0 на новые порты](https://github.com/XXcipherX/vkturn-vps-setup#csqtt-250-с-docker-compose).

Проект Compose и контейнер называются
`csqtt25`, образ — `ghcr.io/xxcipherx/csqtt-server:2.5.0`.
База хранится в `/opt/csqtt25-docker/data`. Старая база остаётся в своём
каталоге. Интерфейс `csqtt1` и NAT новой версии находятся внутри контейнера.
Публичный IPv4 определяется через api.ipify.org, если не задан через
`CSQTT25_PUBLIC_IP`. Повторный запуск сохраняет порты,
учётные данные и БД. Для панели создайте туннель с клиентского компьютера
(укажите свой SSH-порт и пользователя).

```bash
ssh -N -L 127.0.0.1:46012:127.0.0.1:46012 -p 22 user@server
```

Откройте `https://127.0.0.1:46012/`. Логин и пароль находятся в полях
`CSQTT_WEB_USER` и `CSQTT_WEB_PASS` файла `/opt/csqtt25-docker/.env` на VPS.

## Что делает установщик

### Развертывание Hysteria 2

Установщик проверяет домен, DNS-записи и необходимые зависимости, затем
создает конфигурацию в `/opt/hysteria-vps-setup` и запускает контейнер в режиме
host network:

| Контейнер | Образ | Назначение |
| --- | --- | --- |
| `hysteria` | `tobyxdd/hysteria:v2` | Hysteria 2 на `443/udp` |

Hysteria слушает только `443/udp`. `443/tcp` занимает MTProto. Его Caddy обслуживает
`80/tcp`, сертификат и локальный HTTPS для маскировки. По умолчанию сертификат
монтируется read-only из
`/opt/mtproto-proxy/caddy/ssl/mtproto-mask/<домен>`.

### Настройка SSH

SSH hardening и firewall включаются разными вопросами. При включении SSH
hardening установщик:

- создает отдельного пользователя с указанным SSH-ключом;
- блокирует пароль нового пользователя;
- предоставляет доступ к `sudo` и группе `docker`;
- отключает вход по SSH для `root` и аутентификацию по паролю;
- переносит SSH на выбранный порт;
- сохраняет действующую SSH-конфигурацию перед изменениями.

Скрипт учитывает как обычный `ssh.service`, так и socket activation через
`ssh.socket`/`sshd.socket`. После изменения нужно открыть новую SSH-сессию и
подтвердить успешный вход. До подтверждения работает safety timer; при отказе
предыдущая конфигурация восстанавливается сразу.

> [!WARNING]
> Перед изменением SSH убедитесь, что у вас есть доступ к веб-консоли или
> rescue-режиму провайдера.

Если SSH hardening отключен, но firewall включен, установщик определяет
единственный фактически слушающий SSH-порт через `sshd -T` и `ss`. Если это
невозможно сделать однозначно, firewall не применяется.

### Firewall

Firewall создаёт только отдельную таблицу `inet hysteria_vps_filter`, не
очищая чужие правила nftables. Он разрешает loopback, established/related,
выбранный SSH-порт, `80/tcp`, `443/tcp`, `46002/tcp`,
`443/udp`, `56000/udp`, `46000/udp` и необходимый ICMP/ICMPv6. Для SSH и новых
TCP-соединений действуют лимиты по IP. Для сервисов счётчики разделены по портам. Входящий трафик по умолчанию
блокируется, исходящий — разрешён. Цепочка `forward` не создаётся, чтобы
маршрутизацией и NAT интерфейсов `wdtt0` и `csqtt1` управляли сами WDTT и CSQTT.
После подтверждения и при загрузке firewall задаёт политику IPv4 `FORWARD DROP`
в iptables. Правила Docker и туннелей сохраняются. Для другого транзитного
трафика нужны явные разрешения. При удалении firewall исходная политика восстанавливается.
Docker публикует `46010/udp` через DNAT и пересылку, поэтому в `HVS_UDP_PORTS`
этот порт добавлять нельзя. До DNAT отдельный лимит защищает новые IPv4-потоки на локальный адрес и опубликованный UDP-порт. Ручные и автоматические блокировки адресов действуют
до DNAT для всех сервисов. Фильтр Hysteria применяется только к локальным
назначениям на `443/udp` и пропускает транзитный QUIC клиентов туннелей.
Вход с интерфейсов `csqtt1` и `wdtt0` к службам самого VPS закрыт.

При повторном `apply` обновляются номера ранее открытых портов сервисов.
Исключённые из списка порты остаются закрытыми. Сохраняются дополнительные порты, лимиты, таймеры, путь к списку
сканеров и `HVS_WHITELIST`. Чтобы ограничить доступ к Hysteria на `443/udp`,
задайте разрешённые IPv4/IPv6 или подсети через запятую. Если указана только
одна семья адресов, для другой доступ закрыт. TCP-порты и остальные UDP-порты
сохраняют свои правила. Лимиты и блокировки действуют и для разрешённых адресов.

```bash
sudo HVS_WHITELIST='203.0.113.0/24,2001:db8::10' bash scripts/firewall.sh apply
sudo HVS_WHITELIST='' bash scripts/firewall.sh apply  # вернуть публичный доступ
```

При первом обновлении со старых правил укажите список явно. Старая версия
не сохраняла его в `firewall.state`. Адрес текущего SSH-клиента больше не
получает доступ ко всем портам. Режим виден в `firewall.sh status` и поле
`firewall_hysteria_whitelist_active` диагностики JSON.

Записи scanner blocklist отбрасываются в `prerouting` до conntrack. Новые
TCP-соединения на открытых портах принимаются только с SYN; для новых UDP-потоков
лимит учитывает IP источника и UDP-порт назначения. Ответы DHCPv4 и DHCPv6 разрешены, чтобы
обновление сетевого адреса работало при ранней загрузке firewall.

Перед применением сохраняется предыдущая таблица и вооружается safety timer.
Нужно проверить новую SSH-сессию и подтвердить доступ. При отказе старая таблица
восстанавливается; при неинтерактивном запуске таймер остаётся активен, если не
задано `HVS_ASSUME_FIREWALL_OK=1`. После подтверждения установщик сразу запускает
и включает `hysteria-vps-firewall.service` для последующих загрузок системы.
Подтверждение ограничено временем таймера с запасом 5 секунд. Скрипт проверяет,
что таймер остановлен и правила остались на месте, прежде чем включить загрузку
firewall при старте системы. Повторная загрузка заменяет таблицу одной транзакцией
nftables. При ошибке сохранения скрипт восстанавливает прежние правила,
файлы и настройку автозапуска.

Встроенный файл `lists/cyberok-skipa-v4.txt` содержит зафиксированный список
IPv4/CIDR известных сканирующих узлов. Он основан на снимке
[`CyberOK_Skipa_ips`](https://github.com/tread-lightly/CyberOK_Skipa_ips/blob/a465e13f4cb43c1692eb650430eb857900558c5d/lists/skipa_cidr.txt)
и дополнен шестью IPv4 `/24`-префиксами AS61280 (ФГУП «ГРЧЦ»), отсутствующими
в этом снимке.
При установке внешние списки не скачиваются. Перед блокировкой nftables пишет в
kernel journal только метаданные пакета с тегом `[scanners-activity]`; payload
не журналируется. Записи дедуплицируются по адресу источника, протоколу и
целевому порту на время `HVS_SCANNER_LOG_TIMEOUT`. Сводка текущей загрузки:

```bash
sudo bash scripts/firewall.sh scanners-hits
```

Сводка показывает последнюю запись каждой группы в столбце `ATTEMPT`.
Логирование ограничено общим лимитом, а отдельное правило продолжает считать и
блокировать все пакеты независимо от того, попали они в журнал или нет.

### UDP/QUIC-профиль

Опциональный профиль сохраняет предыдущие значения и устанавливает максимумы
UDP-буферов 32 MiB: это выше минимальной рекомендации Hysteria 2 и совпадает с
профилем CSQTT. Остальные параметры обработки сетевых очередей остаются
консервативными:

```text
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.netdev_max_backlog = 250000
net.core.netdev_budget = 600
net.core.optmem_max = 65536
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
```

Профиль намеренно не меняет TCP congestion control и не устанавливает ядро:
основной транспорт Hysteria — QUIC поверх UDP. Исходные значения можно
восстановить командой `scripts/optimize.sh delete`.

## Результат установки

Установщик создает клиентский YAML и передает его штатной команде
`hysteria share`, которая формирует URI. Оба файла сохраняются с правами `0600`,
а URI также выводится в терминал:

```text
hysteria2://PASSWORD@example.com:443/?sni=example.com
/var/lib/hysteria-vps-setup/client.yaml
/var/lib/hysteria-vps-setup/client.uri
```

Основные файлы конфигурации:

```text
/opt/hysteria-vps-setup/docker-compose.yml
/opt/hysteria-vps-setup/hysteria/config.yaml
/opt/mtproto-proxy/caddy/ssl/mtproto-mask/<домен>/
```

Служебные файлы:

```text
/var/lib/hysteria-vps-setup/install.env
/var/lib/hysteria-vps-setup/client.yaml
/var/lib/hysteria-vps-setup/client.uri
/var/lib/hysteria-vps-setup/firewall.state
/var/lib/hysteria-vps-setup/optimize.state
/var/lib/hysteria-vps-setup/xanmod.state
/etc/hysteria-vps-setup/firewall.nft
/etc/sysctl.d/90-hysteria-vps-setup.conf
/etc/apt/sources.list.d/xanmod-release.sources
```

При повторной установке заменяемые файлы копируются в:

```text
/var/backups/hysteria-vps-setup/<timestamp>/
```

## Диагностика

Запустить полный отчет:

```bash
sudo bash scripts/diagnose.sh
```

Получить результат в JSON:

```bash
sudo bash scripts/diagnose.sh --json
```

Скрипт проверяет серверный и клиентский YAML, согласованность пароля, права
доступа, Compose, контейнеры Hysteria, MTProto, WDTT и CSQTT, DNS, слушатели
всего стека, nftables, scanner blocklist/logging, сохранённые правила, службу
загрузки firewall, состояние таймера отката, UDP/QUIC sysctl и активность XanMod.
При критической ошибке команда завершается с ненулевым кодом.

| Переменная | Значение по умолчанию | Описание |
| --- | --- | --- |
| `HVS_INSTALL_DIR` | `/opt/hysteria-vps-setup` | Директория установки |
| `HVS_STATE_DIR` | `/var/lib/hysteria-vps-setup` | Директория состояния |
| `HVS_FIREWALL_TABLE` | `hysteria_vps_filter` | Имя таблицы nftables |

## Управление firewall

```bash
sudo SSH_PORT=2222 bash scripts/firewall.sh apply
sudo bash scripts/firewall.sh status
sudo bash scripts/firewall.sh scanners-hits
sudo bash scripts/firewall.sh block 203.0.113.10
sudo bash scripts/firewall.sh unblock 203.0.113.10
sudo bash scripts/firewall.sh block 2001:db8:1::/64
sudo bash scripts/firewall.sh unblock 2001:db8:1::/64
sudo bash scripts/firewall.sh blocklist
sudo bash scripts/firewall.sh delete
```

Ручной список `/etc/hysteria-vps-setup/manual-blocklist.txt` хранится вне Git и
сохраняется после `delete`. Команды `block`/`unblock` принимают один IPv4 или IPv6
адрес или подсеть CIDR. Они меняют только ручные блокировки, проверяют SSH и
сохраняют результат для загрузки после reboot. Если подтверждение не получено,
изменение ручного списка тоже отменяется. Ручная блокировка действует до
правил whitelist и логирования сканеров. Счётчики при применении сбрасываются.
Подсети нормализуются, например `192.0.2.7/24` сохраняется как `192.0.2.0/24`.
`unblock` снимает именно указанную запись. Более широкая блокировка остаётся.

Проверить правила без применения:

```bash
sudo HVS_DRY_RUN=1 SSH_PORT=2222 \
  HVS_WHITELIST="203.0.113.10,2001:db8::10" \
  bash scripts/firewall.sh apply
```

| Переменная | Значение по умолчанию | Описание |
| --- | --- | --- |
| `SSH_PORT` | сохраненный порт или `22` | Разрешенный SSH-порт |
| `HVS_TCP_PORTS` | сохранённые или `80,443,46002` | Публичные TCP-порты MTProto и CSQTT web-панели |
| `HVS_UDP_PORTS` | сохранённые или `443,56000,46000` | Публичные UDP-порты Hysteria, WDTT и CSQTT |
| `HVS_WHITELIST` | пусто | IPv4, IPv6 или CIDR для `443/udp` |
| `HVS_BLOCKLIST_FILE` | `lists/cyberok-skipa-v4.txt` | Локальный IPv4/CIDR blocklist |
| `HVS_SCANNER_LOG_GLOBAL_RATE` | `30` | Общий лимит записей в минуту после burst |
| `HVS_SCANNER_LOG_GLOBAL_BURST` | `50` | Общий burst записей |
| `HVS_SCANNER_LOG_TIMEOUT` | `1h` | Пауза перед новой записью для адреса, протокола и порта |
| `HVS_SCANNER_LOG_SET_SIZE` | `16384` | Максимум ключей дедупликации журнала |
| `HVS_SYN_RATE` | `200` | Лимит новых TCP-соединений в секунду для одного IP |
| `HVS_SYN_BURST` | `400` | Допустимый burst TCP-соединений |
| `HVS_UDP_RATE` | `200` | Лимит пакетов новых UDP-потоков в секунду для одного IP |
| `HVS_UDP_BURST` | `400` | Допустимый burst новых UDP-потоков |
| `HVS_SSH_RATE` | `6` | Лимит новых SSH-соединений в минуту для одного IP |
| `HVS_SSH_BURST` | `5` | Допустимый burst SSH-соединений |
| `HVS_ICMP_RATE` | `10` | Лимит ICMP echo в секунду для одного IP |
| `HVS_ICMP_BURST` | `20` | Допустимый burst ICMP echo |
| `HVS_ICMP_TIMEOUT` | `5m` | Время жизни ICMP meter-записи |
| `HVS_SSH_TIMEOUT` | `15m` | Время жизни SSH meter-записи |
| `HVS_SVC_TIMEOUT` | `5m` | Время жизни TCP/UDP service meter-записи |
| `HVS_SAFETY_DELAY` | `300` | Задержка автоматического отката в секундах |
| `HVS_ASSUME_FIREWALL_OK` | `0` | `1` для неинтерактивного подтверждения |
| `HVS_DRY_RUN` | `0` | `1` для проверки правил без применения |
| `HVS_CONF_DIR` | `/etc/hysteria-vps-setup` | Директория конфигурации |
| `HVS_STATE_DIR` | `/var/lib/hysteria-vps-setup` | Директория состояния |

## Управление UDP/QUIC-профилем

```bash
sudo bash scripts/optimize.sh apply
sudo bash scripts/optimize.sh status
sudo bash scripts/optimize.sh delete
```

| Переменная | Значение по умолчанию | Описание |
| --- | --- | --- |
| `HVS_UDP_BUFFER_BYTES` | `33554432` | Значения `rmem_max` и `wmem_max`, согласованные с CSQTT |
| `HVS_UDP_MIN_BYTES` | `16384` | Минимальные UDP receive/send buffers |
| `HVS_NETDEV_MAX_BACKLOG` | `250000` | Максимум пакетов во входной очереди CPU |
| `HVS_NETDEV_BUDGET` | `600` | Пакетов за цикл kernel networking poll |
| `HVS_OPTMEM_MAX` | `65536` | Максимум ancillary buffer на сокет |
| `HVS_DRY_RUN` | `0` | `1` для проверки без изменений |
| `HVS_STATE_DIR` | `/var/lib/hysteria-vps-setup` | Директория состояния |

Допустимый диапазон `HVS_UDP_BUFFER_BYTES` — от 1 MiB до 1 GiB.
При наличии `/opt/csqtt-docker/.env` применяется минимум 32 MiB, в том числе
при удалении профиля. Удаление сохраняет значения, изменённые после настройки.

## Ядро XanMod

XanMod полностью отделён от обычной установки Hysteria. Основной установщик
его не вызывает и не требует перезагрузки. Используйте помощник только если вам
осознанно нужно более новое ядро; штатное Debian-ядро при установке не удаляется.

```bash
# Только проверить совместимость, ничего не устанавливая.
sudo bash scripts/xanmod.sh probe

# Установить LTS-ветку, затем перезагрузить VPS.
sudo bash scripts/xanmod.sh install
sudo reboot

# Проверить активное ядро.
sudo bash scripts/xanmod.sh status
```

По умолчанию выбирается LTS-пакет и максимально подходящий CPU psABI уровень с
безопасным fallback: `x64v3 -> x64v2 -> x64v1`. Для других веток и точного
пакета доступны:

```bash
sudo HVS_XANMOD_BRANCH=main bash scripts/xanmod.sh install
sudo HVS_XANMOD_BRANCH=edge bash scripts/xanmod.sh install
sudo HVS_XANMOD_BRANCH=rt bash scripts/xanmod.sh install
sudo HVS_XANMOD_PACKAGE=linux-xanmod-lts-x64v3 bash scripts/xanmod.sh install
```

| Переменная | Значение по умолчанию | Описание |
| --- | --- | --- |
| `HVS_XANMOD_BRANCH` | `lts` | `lts`, `main`, `edge` или `rt` |
| `HVS_XANMOD_REPO_URL` | `https://deb.xanmod.org` | HTTPS-зеркало APT с проверкой ключа XanMod |
| `HVS_XANMOD_PACKAGE` | пусто | Точное имя пакета вместо автоопределения |
| `HVS_XANMOD_DKMS_TOOLS` | `0` | `1` для установки минимального DKMS toolchain |
| `HVS_STATE_DIR` | `/var/lib/hysteria-vps-setup` | Директория состояния |

Скрипт отказывается работать внутри OpenVZ/LXC/другого контейнера, проверяет
архитектуру и полный fingerprint ключа репозитория. `remove` разрешён только
после загрузки в штатное ядро:

```bash
sudo bash scripts/xanmod.sh remove
```

## Обновление

```bash
sudo docker compose -f /opt/hysteria-vps-setup/docker-compose.yml pull
sudo docker compose -f /opt/hysteria-vps-setup/docker-compose.yml up -d
sudo bash scripts/diagnose.sh
```

## Разработка

Локальный smoke-тест:

```bash
bash tests/smoke.sh
```

GitHub Actions также проверяет Bash-синтаксис, запускает ShellCheck, рендерит и
разбирает YAML-шаблоны, выполняет smoke-тесты, валидирует правила через `nft -c`
и проверяет их реальными пакетами в изолированных network namespaces, включая
порты WDTT и CSQTT, изоляцию `csqtt1` и отсутствие цепочки `forward`.
В задании `stack` MTProto с Caddy, Hysteria, WDTT и обе версии CSQTT
работают на одном GitHub runner. Для выпуска тестового сертификата используется
замена Certbot. Проверяются общая пара сертификата и ключа, HTTPS и QUIC на
порту 443, доступность панелей, ограничение UDP до Docker DNAT, изоляция
сетевых пространств и повторный запуск. Серверы WDTT и CSQTT запускаются
из публичных образов без доступа к приватным установщикам.
Отдельная еженедельная проверка загружает актуальный образ
`tobyxdd/hysteria:v2` и проверяет конфигурацию с внешним TLS-сертификатом.

## Документация

- [Установка Hysteria 2](https://v2.hysteria.network/docs/getting-started/Installation/)
- [Настройка сервера](https://v2.hysteria.network/docs/getting-started/Server/)
- [Полная конфигурация сервера](https://v2.hysteria.network/docs/advanced/Full-Server-Config/)
- [Рекомендации по производительности](https://v2.hysteria.network/docs/advanced/Performance/)
- [Формат URI](https://v2.hysteria.network/docs/developers/URI-Scheme/)
- [Исходный код Hysteria 2](https://github.com/apernet/hysteria)
