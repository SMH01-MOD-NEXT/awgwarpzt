# TASK_PLAN

- [x] Research WARP Zero Trust registration, Access OTP flow, AWG params
- [x] Port QUIC Initial generator (verified byte-identical to quic.js)
- [x] Scaffold (go.mod, docs, license)
- [x] Core packages: i18n, awg, endpoints, warp, auth, config, profile
- [x] Interactive CLI + entry point
- [x] Unit tests (golden QUIC vector, config formats, endpoints, auth parsing, profiles, locales)
- [x] CI workflow (vet + test, 9-target matrix build, tagged release with SHA256SUMS)
- [/] Green CI run
- [ ] Live test: Access OTP login + ZT registration against a real team
