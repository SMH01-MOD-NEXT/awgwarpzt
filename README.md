# awgwarpzt

AmneziaWG config generator for **Cloudflare WARP Zero Trust**, regular **Cloudflare WARP** (WireGuard / AWG and MASQUE) and **Proton VPN** free servers. A single static CLI binary: log in to Cloudflare Zero Trust with email + one-time code (or paste a JWT), register a WARP device and generate AmneziaWG / WireSock / WireGuard configs.

AWG obfuscation parameters and the QUIC Initial generator are ported from ProtonVPN-Next-WEB.

## Features

- Real Cloudflare Zero Trust login (email one-time code) right in the CLI.
- Also accepts a pasted Access JWT or a `com.cloudflare.warp://.../auth?token=...` URL.
- X25519 device registration against the WARP API (`Cf-Access-Jwt-Assertion`).
- AmneziaWG (AWG2) output, three masking variants:
  1. bundled QUIC Initial preset
  2. freshly generated QUIC Initial for `www.cloudflare.com`
  3. bundled SIP INVITE preset (I1 + I2)
- WireSock and plain WireGuard output.
- Saved profiles, endpoint/port overrides, English and Russian UI.
- Config checker: handshake, ping, HTTP response, exit IP and Ookla speedtest through a userspace tunnel (`awgwarpzt check`, no root).
- Pure Go, static binaries from CI.

## Build

```sh
go build -trimpath -o awgwarpzt ./cmd/awgwarpzt
```

CI builds Linux / Android (Termux) / Windows / macOS / FreeBSD binaries on every push; tags `v*` publish a GitHub release.

## Android / Termux

Use the `awgwarpzt-android-arm64` (or `android-arm` for 32-bit devices) artifact. The `linux-*` builds are static non-PIE binaries and Android refuses to run them (`unexpected e_type: 2`).

Shared storage (`/sdcard`, Downloads) is mounted `noexec`, so copy the binary into Termux first:

```sh
cp ~/storage/downloads/awgwarpzt-android-arm64 $PREFIX/bin/awgwarpzt
chmod +x $PREFIX/bin/awgwarpzt
awgwarpzt
```

Or build natively: `pkg install golang git`, clone the repo, then `go build -o $PREFIX/bin/awgwarpzt ./cmd/awgwarpzt`.

To import configs into the AmneziaWG app, run `termux-setup-storage` once and save to `~/storage/downloads/<name>.conf`.

## Usage

```sh
awgwarpzt            # interactive menu
awgwarpzt --lang ru  # Russian UI
awgwarpzt --version
```

## DNS presets

When generating a config you pick the `DNS =` servers from presets grouped as
public (Cloudflare, Google, Quad9, Control D, AdGuard unfiltered, Yandex),
filtering (ads, malware, family) and smart DNS for geo-blocked services
(Bezmezhau, GeoHide RU/EU, Comss.one, Astracat, XyZ, Malw.link, Zapret, DNS-AI,
Xbox DNS), or enter your own IP addresses. Smart DNS services are third-party
and change addresses often; the list was checked in December 2026.

## Zero Trust endpoints and ZIP export

The binary ships the results of a Zero Trust handshake scan (2026-12-01):
1052 IPv4:port pairs were checked, 877 answered. 162.159.192/193/195.x and the
8.x community prefixes answer; 162.159.204.x and 188.114.96-99.x did not.

- In *Generate config*, type `l` at the endpoint prompt to print the passed
  list, or enter `host:port` directly (e.g. `8.39.204.1:500`).
- *Export configs for all endpoints (ZIP)* writes one config per endpoint:
  `passed/` (answered the scan), `not-passed/` (checked, no answer from the
  scan host) and `endpoints.csv`. File names are at most 15 characters
  (`193.4-2408.conf`), so AmneziaWG/WireGuard apps can import the ZIP as is.
- The same export works for regular WARP and Proton profiles. WARP:
  `registered.conf` (the endpoint returned at registration) plus `endpoints/`
  with every catalogue host (samples or all) on every official port. Proton: one
  config per free server in a folder per exit country (`NL/NL-FREE-12.conf`),
  optionally limited to a list of countries; the server list is refreshed or
  taken from the profile cache. MASQUE has a single config, so it has no export.

The scan only checks the handshake from one network; results from your ISP
may differ. Every config in the ZIP contains your private key, so keep it
private.

### Verified endpoints (default)

The default set is 54 endpoints that carried real traffic through the Zero
Trust tunnel in a Throne test (2026-12-01), best latency first; all of them are
in 162.159.193.x. Pressing Enter at the endpoint prompt uses the best one
(`162.159.193.4:1180`), `l` prints the list, `r` keeps the registered endpoint.
The ZIP export offers verified / passed / all, with verified as the default.

## Endpoint tester (`awgwarpzt test`)

Checks endpoints from your own network without root, TUN or importing configs:
for every endpoint it sends the AmneziaWG masking packets, completes a real
WireGuard handshake with your profile key and pings `1.1.1.1` *through the
encrypted tunnel* (ICMP inside the tunnel), so a result means the data path works.

```sh
awgwarpzt test                          # the 54 verified endpoints (default set)
awgwarpzt test -set passed              # the 877 that passed the handshake scan
awgwarpzt test -set all                 # all 1052 scanned IPs
awgwarpzt test -csv result.csv -zip working.zip   # save results + configs of working IPs
awgwarpzt test -endpoints 162.159.193.4,8.39.204.1:500
awgwarpzt test -file my-ips.txt -j 8 -count 5
```

Flags: `-profile`, `-set verified|passed|all`, `-endpoints`, `-file` (one `host[:port]`
per line, port defaults to 2408), `-target` (IPv4 to ping), `-count`, `-timeout`,
`-j` (parallel endpoints, default 16), `-retry` (extra passes for failures,
default 2), `-variant 0..3` (masking: none, QUIC preset, fresh QUIC, SIP),
`-top`, `-csv`, `-zip` with `-format` and `-dns`. Ctrl+C stops and prints
what was measured so far.

All sessions use the same device key; with many parallel sessions some replies
get lost, which the retry pass fixes. Lower `-j` on slow or lossy links.

## Regular WARP, MASQUE and Proton VPN

- **Regular WARP** (menu 3): anonymous consumer registration, no account needed. Same formats and AWG masking variants as Zero Trust; Enter keeps the endpoint returned at registration, `l` shows sample addresses of the consumer ranges.
- **WARP MASQUE** (menu 4, consumer WARP only): registers a device and enrolls a P-256 key for MASQUE, then writes a mihomo (Clash Meta) YAML (`*-msq.yaml`) with server, port (443, 500, 1701, 4500, 4443, 8443, 8095) and SNI. Requires a mihomo build with MASQUE support. Zero Trust stays WireGuard / AWG.
- **Proton VPN** (menu 5): guest session as in ProtonVPN-Next-WEB (Android device profiles, rotated on captchas), Ed25519 key certificate in persistent mode, live server list with load and score. Pick a country (Enter = fastest) and a server, then the obfuscation preset:

  | Preset | Jc / Jmin / Jmax | Notes |
  |---|---|---|
  | none | – | plain WireGuard |
  | off | 0 / 0 / 0 | AWG keys present, no junk |
  | low (default) | 3 / 1 / 3 | |
  | medium | 10 / 50 / 100 | |
  | high | 20 / 400 / 800 | |

  All AWG presets use S1–S4 = 0, H1–H4 = 1–4 and one of five QUIC-like I1 signatures (random per config). WARP parameters do not work with Proton. Ports: 51820, 443, 88, 1194, 1224, 4500, 4569, 5060, 5995, 80. DNS defaults to Proton DNS (10.2.0.1).
- `awgwarpzt test` works with Zero Trust profiles only; the ZIP export works
  with WARP, Zero Trust and Proton.

## Config checker (`awgwarpzt check`)

Brings a WireGuard / AmneziaWG config up in a userspace tunnel (amneziawg-go +
gVisor netstack: no root, no TUN, nothing changes in the system routing) and
measures, like the Throne "Test" menu:

1. **Handshake**: time to a completed (Amnezia)WireGuard handshake. Without it the
   check stops: wrong key, blocked endpoint or AWG parameters the server rejects.
2. **Ping**: ICMP echo to `1.1.1.1` inside the tunnel, loss and min/avg/max.
3. **Response**: HTTP GET to `https://www.gstatic.com/generate_204`; the first
   request includes DNS + TCP + TLS, the repeated one is the pure round trip.
4. **Exit IP**: country, Cloudflare colo and `warp=` from `cdn-cgi/trace`.
5. **Speed**: Ookla speedtest (speedtest.net servers, HTTP mode) through the
   tunnel: nearest server, latency/jitter, download and upload.

```sh
awgwarpzt check warp-awg.conf
awgwarpzt check -no-speed -count 10 proton-nl.conf
awgwarpzt check -server 71342 -duration 15s -no-upload zt.conf
```

Flags: `-count` (pings, default 5), `-target` (ping IP, default 1.1.1.1), `-url`,
`-timeout` (per probe, 3s), `-handshake-timeout` (12s), `-no-speed`,
`-no-upload`, `-server` (Ookla server id), `-duration` (per speed stage, 10s),
`-lang`. Exit code 0 when everything passed, 1 on failures, 2 on usage errors.
The TUI has the same check in its menu (it offers the last generated config).

Works for Zero Trust, regular WARP and Proton configs. MASQUE YAML cannot be
checked (needs a MASQUE client such as mihomo). The speed is measured through a
userspace stack in a single process, so it can be lower than in the native
client on fast links.

### Mass check

`check` also checks many configs in one run: every endpoint of the saved WARP
and Zero Trust profiles and every Proton server, or all `.conf` files in a
folder. Each config gets its own userspace tunnel (own netstack and UDP socket),
so the tunnels run in parallel (`-j`, default 8) without touching the system.

```sh
awgwarpzt check -all                          # WARP + Zero Trust + Proton
awgwarpzt check -kind warp -warp-set all      # all WARP hosts x ports
awgwarpzt check -kind zt -zt-set passed
awgwarpzt check -kind proton -proton-country NL,DE
awgwarpzt check ~/configs/                    # every .conf in the folder
awgwarpzt check -all -quick -j 16             # handshake + ping only
awgwarpzt check -all -speed-top 3 -csv out.csv
awgwarpzt check -all -save 5                  # also save the 5 best configs
awgwarpzt check -kind proton -j 1 -save 3 -save-dir ~/best
```

- Handshake, ping, HTTP response and exit IP run in parallel. Speed runs only
  for the best `-speed-top N` results and one at a time: parallel speed tests
  would share the same uplink and give meaningless numbers.
- All endpoints of a WARP / Zero Trust profile use one key, and the server keeps
  only the newest session per key, so parallel tunnels can lose each other's
  replies. Items without a handshake or ping get a sequential retry pass
  (`-retry`, default 1). Proton servers have separate keys.
- In a mass check the handshake timeout is 6s (`-handshake-timeout` overrides it),
  HTTP checks get one extra attempt.
- Results are sorted (working first, then loss, ping, handshake). The table shows
  the top `-top` rows (30, `0` = all); `*` marks partial results (ping works,
  HTTP or exit IP failed). `-csv` writes every row with the error text.
- Sets: `-warp-set sample|all` (sample = `.1` hosts), `-zt-set verified|passed|all`.
  `-profile` limits the check to one profile, `-format amneziawg|wireguard` and
  `-variant` choose the config flavour. MASQUE profiles are skipped.
- Proton is never contacted during a check, so it works where the Proton API
  is blocked. The free server list is cached in the profile when it is created
  and refreshed every time a Proton config is generated (the generator falls
  back to the cache when Proton is unreachable). Profiles created before this
  change need one generation to fill the cache. An expired key certificate is
  reported: generate a Proton config to renew it.
- `-save N` writes the N best working configs (full or partial result, or an
  open TCP port with `-tcping`) into `-save-dir` (default
  `awgwarpzt-best-<date-time>`), named by rank (`1-193.150-8854.conf`), plus
  `endpoints.csv` with the endpoint, status, ping and speed. `-j 1` checks one
  config at a time.
- Exit code 0 when at least one config works.

The TUI menu has a "Mass check" entry with the same choices. Before the check
it asks whether to check several configs at once (Y by default; better off for
Proton) and how many of the best configs to save (0 by default).

#### TCPing

`-tcping` skips the tunnel entirely: it opens plain TCP connections to the
endpoint addresses, so hundreds of addresses take about a second and no AWG
is started. It answers "does traffic to this IP get through at all" (IP or
routing blocks), not "does WireGuard / AmneziaWG work" (UDP protocol blocking is
visible only in the full check).

```sh
awgwarpzt check -all -tcping                  # every WARP / ZT / Proton address, TCP 443
awgwarpzt check -kind proton -tcping -csv tcp.csv
awgwarpzt check -kind warp -tcping -tcp-port 0  # TCP on the endpoint port number
awgwarpzt check -tcping ~/configs/
```

- Port: `-tcp-port` (default 443, which Cloudflare and Proton servers accept;
  `0` = the number of the UDP endpoint port). `-tcp-count` attempts per address
  (3), `-timeout` per attempt (2s in this mode), `-j` addresses in parallel (64).
- A completed connection (open) and a reset (RST, port closed) both count as
  reachable; only timeouts and ICMP errors are losses. Addresses shared by
  several items (WARP host with several ports) are probed once.
- Proton uses the cached server list, so it also works where the API is blocked.
- In the TUI mass check choose mode 2.

## Environment

- `AWGWARPZT_LANG` — `en` / `ru`.
- `AWGWARPZT_REG_URL` — override the WARP registration URL.
- `AWGWARPZT_CONSUMER_REG_URL`, `AWGWARPZT_MASQUE_REG_URL` — override the regular WARP / MASQUE registration URLs.
- `AWGWARPZT_PROTON_API` — override the Proton API base (HTTPS only).
- `AWGWARPZT_HOME` — override the profile directory.

## Security

- Profiles (private keys, device tokens, Proton session tokens) are stored with `0600` permissions; generated configs too.
- HTTPS only; Access cookies stay on the team host; the Zero Trust token is never printed.

---

# awgwarpzt (RU)

Генератор конфигов AmneziaWG для **Cloudflare WARP Zero Trust**. Один бинарь без зависимостей: вход в Zero Trust по почте и коду из письма (или вставка JWT), регистрация устройства WARP, генерация конфигов AmneziaWG / WireSock / WireGuard.

Запуск: `awgwarpzt` → меню: вход, профили, генерация конфига, язык.

Параметры AWG и генератор QUIC I1 взяты из ProtonVPN-Next-WEB.

### Android / Termux

Качайте артефакт `awgwarpzt-android-arm64` (или `android-arm` для 32-битных устройств): сборки `linux-*` Android не запускает (`unexpected e_type: 2`). Из «Загрузок» запускать нельзя, скопируйте бинарь в Termux:

```sh
cp ~/storage/downloads/awgwarpzt-android-arm64 $PREFIX/bin/awgwarpzt
chmod +x $PREFIX/bin/awgwarpzt
awgwarpzt
```

Для импорта в AmneziaWG один раз выполните `termux-setup-storage` и сохраняйте конфиг в `~/storage/downloads/<имя>.conf`.

### DNS-пресеты

При генерации конфига можно выбрать строку `DNS =` из пресетов: публичные,
с фильтрацией (реклама, вирусы, семейные) и smart DNS для обхода
геоблокировок (Bezmezhau, GeoHide, Comss.one и др.), либо ввести свои IP.
Smart DNS — сторонние сервисы, адреса меняются; список актуален на декабрь 2026.

### Эндпоинты Zero Trust и экспорт в ZIP

В бинарь встроены результаты скана Zero Trust handshake (2026-12-01): проверено
1052 пары IPv4:порт, ответили 877.

- В «Сгенерировать конфиг» введите `l` на вопросе об эндпоинте, чтобы увидеть
  список прошедших, или сразу `хост:порт` (например, `8.39.204.1:500`).
- «Экспорт конфигов для всех эндпоинтов (ZIP)» создаёт по конфигу на эндпоинт:
  `passed/`, `not-passed/` и `endpoints.csv`. Имена не длиннее 15 символов,
  поэтому ZIP можно импортировать в AmneziaWG/WireGuard целиком.
- Тот же экспорт работает для обычного WARP и Proton. WARP: `registered.conf`
  (эндпоинт с регистрации) и папка `endpoints/` со всеми хостами каталога
  (образцы или все) на всех официальных портах. Proton: конфиг на каждый
  бесплатный сервер, по папке на страну выхода (`NL/NL-FREE-12.conf`), можно
  ограничить списком стран; список серверов обновляется или берётся из кэша
  профиля. У MASQUE один конфиг, экспорт ему не нужен.

Скан проверяет только handshake из одной сети, у вашего провайдера результат
может отличаться. В каждом конфиге лежит приватный ключ, не публикуйте архив.

#### Проверенные эндпоинты (по умолчанию)

Набор по умолчанию — 54 эндпоинта, через которые в тесте Throne (2026-12-01) реально
шёл трафик, отсортированы по задержке; все из 162.159.193.x. Enter на вопросе об
эндпоинте берёт лучший (`162.159.193.4:1180`), `l` показывает список, `r` оставляет
эндпоинт с регистрации. В экспорте ZIP выбор: проверенные / прошедшие / все, по
умолчанию — проверенные.

### Тестер эндпоинтов (`awgwarpzt test`)

Проверяет эндпоинты из вашей сети без root, TUN и импорта конфигов: на каждый
эндпоинт отправляются пакеты маскировки AmneziaWG, выполняется настоящий
WireGuard handshake вашим ключом и пинг `1.1.1.1` *внутри туннеля*, то есть
результат значит, что трафик реально ходит.

```sh
awgwarpzt test                          # 54 проверенных эндпоинта (набор по умолчанию)
awgwarpzt test -set passed              # 877 прошедших скан handshake
awgwarpzt test -set all                 # все 1052 просканированных IP
awgwarpzt test -csv result.csv -zip working.zip   # результаты + конфиги рабочих IP
awgwarpzt test -endpoints 162.159.193.4,8.39.204.1:500
awgwarpzt test -file my-ips.txt -j 8 -count 5
```

Флаги: `-profile`, `-set verified|passed|all`, `-endpoints`, `-file` (по `хост[:порт]` на
строку, порт по умолчанию 2408), `-target`, `-count`, `-timeout`, `-j`
(параллельно, по умолчанию 16), `-retry` (повторные проходы, по умолчанию 2),
`-variant 0..3` (маскировка: нет, QUIC-пресет, свежий QUIC, SIP), `-top`,
`-csv`, `-zip` вместе с `-format` и `-dns`. Ctrl+C останавливает и показывает
уже измеренное.

Все сессии идут с одним ключом устройства; при большом параллелизме часть
ответов теряется, это исправляет повторный проход. На медленной сети уменьшите `-j`.

### Обычный WARP, MASQUE и Proton VPN

- **Обычный WARP** (пункт 3): анонимная регистрация без аккаунта, те же форматы и варианты маскировки AWG, что и для Zero Trust.
- **WARP MASQUE** (пункт 4, только обычный WARP): регистрация устройства и привязка ключа P-256, на выходе YAML для mihomo (Clash Meta) с сервером, портом и SNI. Нужна сборка mihomo с поддержкой MASQUE. Для Zero Trust остаются только WireGuard / AWG.
- **Proton VPN** (пункт 5): гостевая сессия как в ProtonVPN-Next-WEB, сертификат ключа Ed25519, список серверов с нагрузкой. Выбор страны (Enter = самый быстрый), сервера и пресета обфускации (none / off / low по умолчанию / medium / high, см. таблицу выше). Параметры WARP с Proton не работают. DNS по умолчанию: DNS Proton (10.2.0.1).
- `awgwarpzt test` работает только с профилями Zero Trust; экспорт в ZIP — с
  WARP, Zero Trust и Proton.

### Проверка конфига (`awgwarpzt check`)

Поднимает конфиг WireGuard / AmneziaWG в пользовательском туннеле
(amneziawg-go + netstack gVisor: без root и TUN, системная маршрутизация не
меняется) и меряет, как меню «Тест» в Throne:

1. **Хэндшейк**: время до завершённого рукопожатия. Без него проверка
   останавливается: неверный ключ, заблокированный эндпоинт или параметры AWG,
   которые сервер не принимает.
2. **Пинг**: ICMP до `1.1.1.1` внутри туннеля, потери и мин/сред/макс.
3. **Ответ**: HTTP GET на `https://www.gstatic.com/generate_204`; первый запрос
   включает DNS + TCP + TLS, повторный показывает чистую задержку.
4. **Выходной IP**: страна, точка Cloudflare и `warp=` из `cdn-cgi/trace`.
5. **Скорость**: speedtest Ookla (серверы speedtest.net, HTTP-режим) через
   туннель: ближайший сервер, задержка/джиттер, загрузка и отдача.

```sh
awgwarpzt check warp-awg.conf
awgwarpzt check -no-speed -count 10 proton-nl.conf
awgwarpzt check -server 71342 -duration 15s -no-upload zt.conf
```

Флаги: `-count` (пингов, 5), `-target` (IP для пинга, 1.1.1.1), `-url`,
`-timeout` (на пробу, 3s), `-handshake-timeout` (12s), `-no-speed`,
`-no-upload`, `-server` (id сервера Ookla), `-duration` (на этап скорости, 10s),
`-lang`. Код выхода 0, если всё прошло, 1 при сбоях, 2 при ошибке аргументов.
В TUI та же проверка есть в меню (подставляется последний созданный конфиг).

Работает для Zero Trust, обычного WARP и Proton. YAML MASQUE проверить нельзя
(нужен клиент с MASQUE, например mihomo). Скорость меряется через
пользовательский стек в одном процессе, на быстрых каналах она может быть ниже,
чем в нативном клиенте.

#### Массовая проверка

`check` проверяет и много конфигов за раз: все эндпоинты сохранённых профилей
WARP и Zero Trust, все серверы Proton или все `.conf` в папке. У каждого
конфига свой пользовательский туннель (свой netstack и UDP-сокет), поэтому
туннели идут параллельно (`-j`, по умолчанию 8) и систему не трогают.

```sh
awgwarpzt check -all                          # WARP + Zero Trust + Proton
awgwarpzt check -kind warp -warp-set all      # все хосты WARP x порты
awgwarpzt check -kind zt -zt-set passed
awgwarpzt check -kind proton -proton-country NL,DE
awgwarpzt check ~/configs/                    # все .conf в папке
awgwarpzt check -all -quick -j 16             # только хэндшейк + пинг
awgwarpzt check -all -speed-top 3 -csv out.csv
awgwarpzt check -all -save 5                  # и сохранить 5 лучших конфигов
awgwarpzt check -kind proton -j 1 -save 3 -save-dir ~/best
```

- Хэндшейк, пинг, HTTP-ответ и выходной IP идут параллельно. Скорость меряется
  только для лучших `-speed-top N` и по очереди: параллельные speedtest делят
  один канал и дают бессмысленные цифры.
- У всех эндпоинтов профиля WARP / Zero Trust один ключ, а сервер держит только
  последнюю сессию на ключ, поэтому параллельные туннели могут терять ответы друг
  друга. Конфиги без хэндшейка или пинга перепроверяются по одному (`-retry`,
  по умолчанию 1). У серверов Proton ключи разные.
- В массовой проверке таймаут хэндшейка 6s (меняется `-handshake-timeout`),
  HTTP-проверки получают ещё одну попытку.
- Результаты отсортированы (рабочие, затем потери, пинг, хэндшейк). Таблица
  показывает первые `-top` строк (30, `0` = все); `*` — частичный результат
  (пинг есть, HTTP или выходной IP не прошли). `-csv` пишет все строки с текстом
  ошибки.
- Наборы: `-warp-set sample|all` (sample = хосты `.1`), `-zt-set verified|passed|all`.
  `-profile` ограничивает одним профилем, `-format amneziawg|wireguard` и
  `-variant` выбирают вид конфига. Профили MASQUE пропускаются.
- Во время проверки к Proton не обращаемся, поэтому она работает и там, где API
  Proton заблокирован. Список бесплатных серверов сохраняется в профиле при его
  создании и обновляется при каждой генерации конфига Proton (если Proton
  недоступен, генератор берёт сохранённый список). Профилям, созданным раньше,
  нужна одна генерация, чтобы заполнить список. Об истёкшем сертификате ключа
  проверка предупреждает: сгенерируйте конфиг Proton, чтобы обновить его.
- `-save N` сохраняет N лучших рабочих конфигов (полный или частичный
  результат, а с `-tcping` — открытый TCP-порт) в `-save-dir` (по умолчанию
  `awgwarpzt-best-<дата-время>`), имена по месту в рейтинге
  (`1-193.150-8854.conf`), плюс `endpoints.csv` с эндпоинтом, статусом, пингом и
  скоростью. `-j 1` проверяет конфиги по одному.
- Код выхода 0, если работает хотя бы один конфиг.

В меню TUI есть пункт «Массовая проверка» с теми же вариантами. Перед проверкой
он спрашивает, проверять ли несколько конфигов одновременно (по умолчанию Y; для
Proton лучше отключить) и сколько лучших конфигов сохранить (по умолчанию 0).

#### TCPing

`-tcping` вообще не поднимает туннель: открывает обычные TCP-соединения к адресам
эндпоинтов, поэтому сотни адресов проверяются примерно за секунду и без AWG. Это
ответ на вопрос «проходит ли трафик до этого IP вообще» (блокировка по IP или
маршрутизации), а не «работает ли WireGuard / AmneziaWG» (блокировку протокола по
UDP видно только в полной проверке).

```sh
awgwarpzt check -all -tcping                  # все адреса WARP / ZT / Proton, TCP 443
awgwarpzt check -kind proton -tcping -csv tcp.csv
awgwarpzt check -kind warp -tcping -tcp-port 0  # TCP на номер порта эндпоинта
awgwarpzt check -tcping ~/configs/
```

- Порт: `-tcp-port` (по умолчанию 443, его принимают серверы Cloudflare и Proton;
  `0` — номер UDP-порта эндпоинта). `-tcp-count` попыток на адрес (3),
  `-timeout` на попытку (в этом режиме 2s), `-j` адресов параллельно (64).
- Установленное соединение (открыт) и сброс (RST, порт закрыт) оба считаются
  доступностью; потерями считаются только таймауты и ICMP-ошибки. Адрес, общий для
  нескольких конфигов (хост WARP с разными портами), проверяется один раз.
- Proton берётся из сохранённого списка серверов, поэтому работает и при
  заблокированном API.
- В массовой проверке TUI — режим 2.
