# awgwarpzt

AmneziaWG config generator for **Cloudflare WARP Zero Trust**. A single, dependency-free CLI binary: log in to Cloudflare Zero Trust with email + one-time code (or paste a JWT), register a WARP device and generate AmneziaWG / WireSock / WireGuard configs.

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
- Go stdlib only, static binaries from CI.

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

The scan only checks the handshake from one network; results from your ISP
may differ. Every config in the ZIP contains your private key, so keep it
private.

## Environment

- `AWGWARPZT_LANG` — `en` / `ru`.
- `AWGWARPZT_REG_URL` — override the WARP registration URL.
- `AWGWARPZT_HOME` — override the profile directory.

## Security

- Profiles (private key, device token) are stored with `0600` permissions; generated configs too.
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

Скан проверяет только handshake из одной сети, у вашего провайдера результат
может отличаться. В каждом конфиге лежит приватный ключ, не публикуйте архив.
