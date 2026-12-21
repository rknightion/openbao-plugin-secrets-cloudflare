# Changelog

## [0.1.5](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.4...v0.1.5) (2026-12-21)


### Bug Fixes

* honour the mount maximum lease TTL and tidy API request errors ([#110](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/110)) ([869cbba](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/869cbba21c6fde0304b297f7a853f63ae37ffe39))

## [0.1.4](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.3...v0.1.4) (2026-12-13)


### Features

* log each successful oauth refresh ([#70](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/70)) ([47317be](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/47317be23e7d2139e21ed80b751073c4e0b5970a))

## [0.1.3](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.2...v0.1.3) (2026-12-13)


### Features

* add OAuth credential mode for the account context ([#66](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/66)) ([7515008](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/75150084ea8803d86142d3f885de25a12de01d0c))


### Bug Fixes

* start no oauth refresh for an abandoned request ([#68](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/68)) ([cf37c2c](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/cf37c2cb655d4a1af1e27d2401927865328df041))

## [0.1.2](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.1...v0.1.2) (2026-12-12)


### Bug Fixes

* **deps:** build with Go 1.27.5 for GO-2026-7052/7051/7038 ([#53](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/53)) ([9775ce3](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/9775ce399b7cac08c5010e871a8e5212f4ae39d9))
* reserve token capacity, preserve rotation recovery and isolate release scans ([#57](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/57)) ([a07cf02](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/a07cf028cd3eb592c94d6e99fbfdc603c129752d))

## [0.1.1](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.0...v0.1.1) (2026-12-06)


### Bug Fixes

* **build:** document the linux/arm64/v8 index entry ([#36](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/36)) ([89ec736](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/89ec7363a3c7a115a6499f7ec3704d04ca7c75f6))

## 0.1.0 (2026-12-06)


### ⚠ BREAKING CHANGES

* reject unknown request fields with HTTP 400 on write paths ([#22](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/22))
* port engine to OpenBao SDK v2, rename module, add NOTICE ([#15](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/15))

### Features

* add info and Prometheus metrics endpoints ([#24](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/24)) ([d6b1bef](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/d6b1bef0846c54c31cad1a79d18753eecb7d7388))
* obao- token names, 429 wait cap and periodic tidy of expired tokens ([#23](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/23)) ([16e26f0](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/16e26f0d1b91c16dd752013ad4c20b63e2b1cb1f))
* port engine to OpenBao SDK v2, rename module, add NOTICE ([#15](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/15)) ([82b90a7](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/82b90a751b7e0cb3e6a4938ddcd8140470b43ae4))
* reject unknown request fields with HTTP 400 on write paths ([#22](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/22)) ([7f9752a](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/7f9752a0283d8315a3652c95afe5d41905570e46))


### Bug Fixes

* **deps:** update module github.com/prometheus/common to v0.74.0 ([#26](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/26)) ([9f6cdc5](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/9f6cdc505165ca5e20e4213eac30f67bb99083ae))
* forward credential minting from standbys to the active node ([#17](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/17)) ([ab67f03](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/ab67f030dfedc52a0e85ac13c6b47d9579195efd))
