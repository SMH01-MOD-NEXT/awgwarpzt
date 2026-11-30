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

CI builds Linux / Windows / macOS / FreeBSD binaries on every push; tags `v*` publish a GitHub release.

## Usage

```sh
awgwarpzt            # interactive menu
awgwarpzt --lang ru  # Russian UI
awgwarpzt --version
```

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
