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
