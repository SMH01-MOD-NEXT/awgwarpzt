# TASK_PLAN

- [x] Research WARP Zero Trust registration, Access OTP flow, AWG params
- [x] Port QUIC Initial generator (verified byte-identical to quic.js)
- [x] Scaffold (go.mod, docs, license)
- [x] Core packages: i18n, awg, endpoints, warp, auth, config, profile
- [x] Interactive CLI + entry point
- [x] Unit tests (golden QUIC vector, config formats, endpoints, auth parsing, profiles, locales)
- [/] CI workflow: written to ci/build.yml; must be moved to .github/workflows/build.yml (token lacks `workflow` scope)
- [ ] Green CI run (first real compile of the code)
- [ ] Live test: Access OTP login + ZT registration against a real team
