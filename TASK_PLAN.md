# TASK_PLAN

- [x] Research WARP Zero Trust registration, Access OTP flow, AWG params
- [x] Port QUIC Initial generator (verified byte-identical to quic.js)
- [x] Scaffold (go.mod, docs, license)
- [x] Core packages: i18n, awg, endpoints, warp, auth, config, profile
- [x] Interactive CLI + entry point
- [x] Unit tests (golden QUIC vector, config formats, endpoints, auth parsing, profiles, locales)
- [x] CI workflow in .github/workflows/build.yml (incl. Android/Termux NDK build)
- [x] Green CI run
- [x] Live test: Access OTP login + ZT registration against a real team
- [x] Find why ZT tunnel gets no replies: userspace handshake probe showed ZT answers only on peers[0].endpoint.v4 (162.159.193.x) with reserved = 0; client_id in data packets triggers a 0xCF error
- [x] Use endpoint.v4, stock H1..H4, drop Reserved, migrate old engage.cloudflareclient.com profiles
- [x] Confirm the generated AWG config connects on the user's devices (gateway=on)
- [x] DNS presets (public, filtering, smart DNS) + custom DNS in config generation
- [x] Built-in list of Zero Trust endpoints that passed the handshake scan
- [x] Bulk ZIP export (one config per checked endpoint)
- [x] On-device endpoint tester: `awgwarpzt test` (handshake + in-tunnel ping, CSV/ZIP)
- [x] Verified endpoint set (54, Throne test) as the default for tester, ZIP export and generator

## Consumer WARP, WARP MASQUE, Proton VPN

- [x] Compare AWG params with warp-generation-config (2026-12-10): Jc 4/40/70 -> 6/10/50, new QUIC preset I1, SIP unchanged
- [x] Update WarpAWG2 + QUIC preset (applies to WARP and Zero Trust)
- [x] Consumer WARP registration (no JWT) + WireGuard/AWG/WireSock rendering
- [x] WARP MASQUE (consumer only): P-256 enrolment + mihomo YAML
- [x] Proton VPN: guest session, Ed25519 cert, server list, Proton-specific AWG presets
- [x] Profile kinds (zt, warp, masque, proton) with backwards-compatible storage
- [x] TUI menu entries + en/ru strings
- [x] Tests, go vet, go build, commits
- [ ] Live check of the new generators on the user's devices

## Config checker

- [x] internal/check: conf parser -> UAPI, userspace AWG tunnel (amneziawg-go + gVisor netstack)
- [x] Handshake, in-tunnel ICMP ping, HTTP response (first / repeated), exit IP via cdn-cgi/trace
- [x] Ookla speedtest through the tunnel (speedtest-go, HTTP mode, live progress on TTY only)
- [x] `awgwarpzt check` subcommand + TUI menu entry + en/ru strings
- [x] gVisor pin: amneziawg-go v1.0.4 tun/netstack does not build against its declared gVisor; vendored as internal/netstack, gVisor go-branch 2026-09-14 (builds with Go 1.26 and 1.27)
- [x] Tests: parser/UAPI, error cases, loopback AWG server (handshake, ping, HTTP, AWG mismatch)
- [x] Live check: warp-free-awg.conf (handshake 251 ms, ping 158 ms, 69/30 Mbit/s)
- [ ] Check on Android/Termux build

## Bulk check

- [x] check.RunBatch: parallel tunnels (-j), status ordering, sequential retry pass for same-key collisions
- [x] Speed only for the top N, sequentially; table + CSV export
- [x] internal/bulk: items from profiles (WARP hosts x ports, ZT candidates, Proton servers with cert renewal) and from files/folders
- [x] `awgwarpzt check -all / -kind / dir` + TUI "Mass check" + en/ru strings
- [x] Tests: batch over loopback server (OK, AWG mismatch, broken item, same-key pair), bulk item builders
- [x] Live check: 180 configs (57 WARP + 123 Proton), 16 tunnels, 5m24s
- [ ] Zero Trust profile live mass check

## Offline Proton servers

- [x] Cache free servers in the Proton profile (servers, servers_fetched; +Inf score survives JSON)
- [x] Fill the cache on profile creation, refresh it on every config generation, fall back to it when Proton is unreachable
- [x] Mass check uses only the cache (no API calls, no certificate renewal), reports cache age, missing cache and expired certificate
- [x] -proton-country accepts a comma-separated list
- [x] Tests: cache filter + JSON round trip + expiry, offline FromProfiles with country filter
- [x] Proton cache filled by generation; offline mass check (TCPing and tunnels) uses it
- [ ] Live: create a Proton profile with Proton blocked afterwards, mass check offline

## TCPing

- [x] check.TCPing / RunTCPing: plain TCP connect (open and RST = reachable), unique addresses probed once, 64 in parallel
- [x] `check -tcping` (-tcp-port, default 443, 0 = endpoint port; -tcp-count), TUI mass check mode 2, table + CSV, en/ru strings
- [x] Tests: open / RST / canceled, dedup, fixed port, table and CSV
- [x] Live: 174 configs (57 WARP + 117 Proton from cache), 132 addresses, 1.3s, all open

## ZIP export for every provider, saving the best, parallel toggle

- [x] Bug: the TUI export refused everything but Zero Trust (`zt_only` guard)
- [x] internal/export: generic entries (Write, WriteDir, SafeName, Ranked) + ZT / WARP / Proton builders
- [x] TUI export: WARP (registered + samples/all x official ports), Proton (fresh or cached servers, country filter, preset/port/DNS), MASQUE explained
- [x] Mass check: ask for multithreading (Y default, hint for Proton) and how many best configs to save (0 default)
- [x] Save the N best working configs by rank + endpoints.csv (tunnel and TCPing modes), CLI `-save` / `-save-dir`
- [x] Tests: SafeName, Ranked, WARP / Proton entries, WriteDir, BestEntries + saveBest
- [x] Live: Proton NL TCPing `-save 3` from the cache, 3 ranked configs + index, 0600 files
- [ ] Live: import a WARP / Proton export ZIP on a device
