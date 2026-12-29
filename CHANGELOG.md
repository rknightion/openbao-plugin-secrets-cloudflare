# Changelog

## [0.1.8](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.7...v0.1.8) (2026-12-29)


### Bug Fixes

* distinguish confirmed provider refusals from uncertain rotation results ([#212](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/212)) ([8e48ec4](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/8e48ec4748aaa52cd46939e3e841a05c8d65c750))
* reject redacted configuration writes and align role validation ([#215](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/215)) ([210a2ad](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/210a2ad751f71b9f940c76db7dc958bfefb82606))

## [0.1.7](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.6...v0.1.7) (2026-12-27)


### Features

* support narrower resource selection on a request ([#171](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/171)) ([33be2ce](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/33be2ce8ccb643d46fbdf3cee502339ed3d1b3d3))
* validate read options and improve token attribution and status reporting ([#168](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/168)) ([5b5495a](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/5b5495ac749b75499d444e4ac2ebf801f0ec2cc2))


### Bug Fixes

* **config:** normalize zero TTL defaults on write and reap stale-account rotation WAL ([#176](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/176)) ([7d0b9b0](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/7d0b9b0a8381686493185fbaaa9621b3d05d0f27))
* **release:** guard publish workflow against overwriting existing tags and assets ([#179](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/179)) ([b618a41](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/b618a416d3b34e9b4a955db74538ade6d32aff11))

## [0.1.6](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.5...v0.1.6) (2026-12-24)


### Features

* **api:** add permission-groups discovery endpoint and strict policy validation ([#145](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/145)) ([322a2b3](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/322a2b377109258b99ef5db5e9955cfabb45016e))
* **config:** add opt-in verify_connection preflight check ([#151](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/151)) ([4fe216d](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/4fe216da8aba8cc14df6fcf5c95076b22523488f))
* **creds:** support per-request ttl override on read and update ([#152](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/152)) ([20a219d](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/20a219d39ba60b70ecd6262e2be3fbfa1c01342c))
* **metrics:** add quota_exhausted mint outcome and OAuth refresh counter ([#150](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/150)) ([e950638](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/e950638c1716ad239a4c33e8440168a9deb316ec))
* **security:** add allowed_permission_groups mount allow-list ([#153](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/153)) ([2b45a1f](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/2b45a1fbc1ba7530d81ffac57d5904668325e9ca))


### Bug Fixes

* **config:** detach root rotation roll/persist contexts and fix recovery advice ([#143](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/143)) ([0ded72f](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/0ded72fff24f102adb049ff47e28bcaa39b5c817))
* **creds:** replace global mint lock with per-scope channel locks ([#144](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/144)) ([1b28c07](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/1b28c07f19bb756255dd730e84fbc1d07f26396f))
* **deps:** update module github.com/prometheus/common to v0.75.0 ([#133](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/133)) ([95d0aab](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/95d0aab7f2d12b1d471f255284ac2b185fc2dcbd))
* **docs:** update stale Vault help text and use ReadRawWithContext ([#154](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/154)) ([440c43a](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/440c43ac97f0012c693108e1158c74a141101fc5))
* **tidy:** record failed account target and error metric when OAuth grant is unavailable ([#146](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/146)) ([f7a1c0b](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/f7a1c0bcee347d101a19359575bf9c2c2b53b79f))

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
