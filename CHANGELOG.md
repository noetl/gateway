# Changelog

All notable changes to this project will be documented in this file.

## [3.24.0](https://github.com/noetl/gateway/compare/v3.23.1...v3.24.0) (2026-12-10)

### Features

* **ingress:** opt-in Stripe event-id dedupe for stripe_signature ([5590910](https://github.com/noetl/gateway/commit/559091028fa22bd48779c7d815f529a49c9dd16a))

### Bug Fixes

* **ingress:** show dedup fields in VerifyConfig Debug (secret stays redacted) ([8c5db7f](https://github.com/noetl/gateway/commit/8c5db7f920231ff5423b4059cfc5922acec887fa))

## [3.23.1](https://github.com/noetl/gateway/compare/v3.23.0...v3.23.1) (2026-12-10)

### Bug Fixes

* **ingress:** redact config response body from error logs ([fa65b19](https://github.com/noetl/gateway/commit/fa65b196a2845b6c4e1a13ba345892d24b10af09))

## [3.23.0](https://github.com/noetl/gateway/compare/v3.22.2...v3.23.0) (2026-12-05)

### Features

* **ingress:** stripe_signature verify type for Stripe webhooks ([a8f392d](https://github.com/noetl/gateway/commit/a8f392d00fcf0957fa641c1f584cc0931c50dbb8))

## [3.22.2](https://github.com/noetl/gateway/compare/v3.22.1...v3.22.2) (2026-11-30)

### Bug Fixes

* **auth:** accept 64-bit user_id from server (noetl/server[#546](https://github.com/noetl/gateway/issues/546)) ([befffc2](https://github.com/noetl/gateway/commit/befffc2cd7f3210aea4ed3e62afda0696b52f608)), closes [noetl/server#607](https://github.com/noetl/server/issues/607)

## [3.22.1](https://github.com/noetl/gateway/compare/v3.22.0...v3.22.1) (2026-11-11)

### Bug Fixes

* **mcp:** a guest tools/call counts against the guest run limits ([e15d527](https://github.com/noetl/gateway/commit/e15d527bce60a55fb8cf405ab4f5abb4478a02dd))

## [3.22.0](https://github.com/noetl/gateway/compare/v3.21.0...v3.22.0) (2026-11-11)

### Features

* **agents:** /noetl/agents with per-user cards, send authorization and owner-only tasks ([eaa793f](https://github.com/noetl/gateway/commit/eaa793fc8c63c42b822e7d1bf180d79cfea326c5))
* **agents:** guest sends count against the guest run limits ([2065e4c](https://github.com/noetl/gateway/commit/2065e4c9c85d0518412067fe49d4b5dea1075180))

## [3.21.0](https://github.com/noetl/gateway/compare/v3.20.0...v3.21.0) (2026-11-10)

### Features

* **mcp:** /noetl/mcp with per-user tools/list and tools/call authorization ([#65](https://github.com/noetl/gateway/issues/65)) ([18c87af](https://github.com/noetl/gateway/commit/18c87af1b47bc8a246af0cb7eee824440d33e25e)), closes [noetl/ai-meta#539](https://github.com/noetl/ai-meta/issues/539) [noetl/ai-meta#539](https://github.com/noetl/ai-meta/issues/539)

## [3.20.0](https://github.com/noetl/gateway/compare/v3.19.0...v3.20.0) (2026-11-08)

### Features

* **gateway:** public read-only DSL KB routes behind GATEWAY_PUBLIC_DSL (off by default) ([#64](https://github.com/noetl/gateway/issues/64)) ([a0a1217](https://github.com/noetl/gateway/commit/a0a121780e409ba73823ee638fbaf34fa09e5132))

## [3.19.0](https://github.com/noetl/gateway/compare/v3.18.0...v3.19.0) (2026-10-27)

### Features

* **authz:** per-playbook rate limits for signed-in users ([#63](https://github.com/noetl/gateway/issues/63)) ([b5c649b](https://github.com/noetl/gateway/commit/b5c649b3bce8a357f9eb110c48886be6e34937a1))

## [3.18.0](https://github.com/noetl/gateway/compare/v3.17.0...v3.18.0) (2026-10-26)

### Features

* **guest:** log the per-playbook guest limits at startup ([33a54e6](https://github.com/noetl/gateway/commit/33a54e6e6cd23d849b459ce8aec4ddaa5613a61a))
* **guest:** per-playbook guest rate limits (GATEWAY_GUEST_PLAYBOOK_LIMITS) ([d75b59d](https://github.com/noetl/gateway/commit/d75b59d51794ae18920e5003063acdf5ad5c5b6f)), closes [noetl/ai-meta#484](https://github.com/noetl/ai-meta/issues/484)

## [3.17.0](https://github.com/noetl/gateway/compare/v3.16.0...v3.17.0) (2026-10-21)

### Features

* **auth:** auth providers, pluggable sign-in playbooks with gateway-minted sessions ([0a54181](https://github.com/noetl/gateway/commit/0a541812dcac558c89f22e91221af20c6d062b4a))

## [3.16.0](https://github.com/noetl/gateway/compare/v3.15.0...v3.16.0) (2026-10-20)

### Features

* opt-in guest sessions for allowlisted public playbooks ([4dc8550](https://github.com/noetl/gateway/commit/4dc85502a15455b85937b4450afc22833ec28423)), closes [noetl/ai-meta#484](https://github.com/noetl/ai-meta/issues/484)
* read the guest token key from a mounted file ([27352bf](https://github.com/noetl/gateway/commit/27352bf28c213f196830ebb24456c8af01700de4)), closes [noetl/ai-meta#484](https://github.com/noetl/ai-meta/issues/484)

### Bug Fixes

* trust only the proxy-appended entry of the client-IP header ([7ad35d8](https://github.com/noetl/gateway/commit/7ad35d8a6fc9491c5ef52cfdbc83478c16cfa909)), closes [noetl/ai-meta#484](https://github.com/noetl/ai-meta/issues/484)

## [3.15.0](https://github.com/noetl/gateway/compare/v3.14.1...v3.15.0) (2026-10-13)

### Features

* **auth:** allow muno/playbooks/threads for end-user sessions ([4cc6b61](https://github.com/noetl/gateway/commit/4cc6b61db5e7661222ef8de796a64ed1bea93c76)), closes [noetl/travel#148](https://github.com/noetl/travel/issues/148)
* **auth:** role-based route authorization on the proxy and GraphQL ([025c9d9](https://github.com/noetl/gateway/commit/025c9d9513aaa8b7303d83dce8f0e84c854ade86))

## [3.14.1](https://github.com/noetl/gateway/compare/v3.14.0...v3.14.1) (2026-10-13)

### Bug Fixes

* **auth:** an explicit null identity is anonymous, not a claim to bind ([89e7d48](https://github.com/noetl/gateway/commit/89e7d48eb7340612ab1f46d25cec4a60641a0966))

## [3.14.0](https://github.com/noetl/gateway/compare/v3.13.0...v3.14.0) (2026-10-13)

### Features

* **auth:** derive playbook caller identity from the verified session ([c9f16dd](https://github.com/noetl/gateway/commit/c9f16dd4257545a28d264d168ea079a6f196456d))

## [3.13.0](https://github.com/noetl/gateway/compare/v3.12.3...v3.13.0) (2026-10-09)

### Features

* register the gateway in the server's runtime registry ([255ca6f](https://github.com/noetl/gateway/commit/255ca6f86a71867b4d66a1d2855e7da5761de68a)), closes [noetl/ai-meta#455](https://github.com/noetl/ai-meta/issues/455) [noetl/ai-meta#455](https://github.com/noetl/ai-meta/issues/455)

## [3.12.3](https://github.com/noetl/gateway/compare/v3.12.2...v3.12.3) (2026-10-04)

### Bug Fixes

* drop the unused base64-compat dep, whose lib is also named `base64` ([c56133f](https://github.com/noetl/gateway/commit/c56133f66df1b267e5810b791aa05d5548fb91e5)), closes [noetl/ai-meta#398](https://github.com/noetl/ai-meta/issues/398) [#1](https://github.com/noetl/gateway/issues/1) [#2](https://github.com/noetl/gateway/issues/2) [noetl/ai-meta#398](https://github.com/noetl/ai-meta/issues/398)

## [3.12.2](https://github.com/noetl/gateway/compare/v3.12.1...v3.12.2) (2026-08-28)

### Bug Fixes

* **event-feed:** delete the dead EventSourceMode instead of hardening it ([2ca8fa0](https://github.com/noetl/gateway/commit/2ca8fa03b1a04e30975bc52a1c3206cdcf24704d)), closes [noetl/ai-meta#243](https://github.com/noetl/ai-meta/issues/243) [noetl/ai-meta#242](https://github.com/noetl/ai-meta/issues/242) [noetl/ai-meta#243](https://github.com/noetl/ai-meta/issues/243)

## [3.12.1](https://github.com/noetl/gateway/compare/v3.12.0...v3.12.1) (2026-08-05)

### Bug Fixes

* **release:** semantic-release never bumped Cargo.toml, so the version froze ([b32535b](https://github.com/noetl/gateway/commit/b32535b84ecad1000d79a0c2799f3c151405be12)), closes [noetl/gateway#41](https://github.com/noetl/gateway/issues/41) [ai-meta#224](https://github.com/noetl/ai-meta/issues/224) [noetl/ai-meta#238](https://github.com/noetl/ai-meta/issues/238) [noetl/ai-meta#224](https://github.com/noetl/ai-meta/issues/224)

## [3.12.0](https://github.com/noetl/gateway/compare/v3.11.0...v3.12.0) (2026-08-05)

### Features

* **metrics:** count authorization outcomes, completing the auth family ([532d156](https://github.com/noetl/gateway/commit/532d156cca2110b6a7bded98d3264ed6ba183336)), closes [noetl/gateway#42](https://github.com/noetl/gateway/issues/42) [noetl/ai-meta#245](https://github.com/noetl/ai-meta/issues/245) [noetl/ai-meta#238](https://github.com/noetl/ai-meta/issues/238)

## [3.11.0](https://github.com/noetl/gateway/compare/v3.10.0...v3.11.0) (2026-08-05)

### Features

* **metrics:** the gateway's silent-failure paths ([05934ff](https://github.com/noetl/gateway/commit/05934ff7a462808756b0395fb9d55ac162dc80dd))

## [3.10.0](https://github.com/noetl/gateway/compare/v3.9.0...v3.10.0) (2026-08-05)

### Features

* **metrics:** count auth outcomes on the gateway edge ([7ce6786](https://github.com/noetl/gateway/commit/7ce6786251e1b31f2bb63032f4adc70ad4965fde)), closes [gateway#41](https://github.com/noetl/gateway/issues/41) [noetl/ai-meta#238](https://github.com/noetl/ai-meta/issues/238)

## [3.9.0](https://github.com/noetl/gateway/compare/v3.8.0...v3.9.0) (2026-08-05)

### Features

* **metrics:** make GATEWAY_AUTH_BYPASS readable from /metrics ([cb6aa9c](https://github.com/noetl/gateway/commit/cb6aa9c11812c0de0bf9382516c7ced92d5ec3ce)), closes [noetl/ai-meta#238](https://github.com/noetl/ai-meta/issues/238)

## [3.8.0](https://github.com/noetl/gateway/compare/v3.7.1...v3.8.0) (2026-08-05)

### Features

* **metrics:** publish build_info so /metrics is never an empty body ([09418c2](https://github.com/noetl/gateway/commit/09418c247eec2cf727bc22d6614ed87f4ff31fad)), closes [noetl/server#316](https://github.com/noetl/server/issues/316) [noetl/worker#233](https://github.com/noetl/worker/issues/233) [noetl/ai-meta#238](https://github.com/noetl/ai-meta/issues/238)

## [3.7.1](https://github.com/noetl/gateway/compare/v3.7.0...v3.7.1) (2026-08-01)

### Bug Fixes

* **startup:** require the EHDB feed + KV addresses instead of degrading silently ([508efaa](https://github.com/noetl/gateway/commit/508efaa2a0c4725d572eb32258720d5e4bdcd243))

## [3.7.0](https://github.com/noetl/gateway/compare/v3.6.0...v3.7.0) (2026-08-01)

### Features

* **callbacks:** drop the NATS callback listener ([151747d](https://github.com/noetl/gateway/commit/151747d3f08d67af6a2fb7889104b75af25e4291))

## [3.6.0](https://github.com/noetl/gateway/compare/v3.5.0...v3.6.0) (2026-08-01)

### Features

* **kv:** move the session cache and request store onto EHDB KV ([a1289a2](https://github.com/noetl/gateway/commit/a1289a2933e4d0b1403e7dec2c8b07cb8c1400a1)), closes [noetl/ehdb#307](https://github.com/noetl/ehdb/issues/307) [noetl/worker#202](https://github.com/noetl/worker/issues/202)

## [3.5.0](https://github.com/noetl/gateway/compare/v3.4.1...v3.5.0) (2026-07-31)

### Features

* **event-feed:** read execution lifecycle off the EHDB feed (flag-gated) ([2ef13d2](https://github.com/noetl/gateway/commit/2ef13d2fe6deeb7fd7bff55eabd10a7d3740a6b9))

## [3.4.1](https://github.com/noetl/gateway/compare/v3.4.0...v3.4.1) (2026-06-26)

### Bug Fixes

* **auth:** validate cache-missed sessions via auth0_validate_session playbook ([#31](https://github.com/noetl/gateway/issues/31)) ([c752eb2](https://github.com/noetl/gateway/commit/c752eb2751f5bc5b87a98e3256bb26544a276548))

## [3.4.0](https://github.com/noetl/gateway/compare/v3.3.0...v3.4.0) (2026-06-12)

### Features

* de-vendor the directive engine onto shared noetl-directives crate ([c29fafe](https://github.com/noetl/gateway/commit/c29fafe742c99598be233d3964f200cd81ba7f49)), closes [noetl/ai-meta#92](https://github.com/noetl/ai-meta/issues/92)

## [3.3.0](https://github.com/noetl/gateway/compare/v3.2.0...v3.3.0) (2026-06-12)

### Features

* push-ingress (Mode C) /ingress/{listener} + auth-gated directive trust ([#90](https://github.com/noetl/gateway/issues/90) Phase 3) ([#28](https://github.com/noetl/gateway/issues/28)) ([942022b](https://github.com/noetl/gateway/commit/942022b2952f4de329fa3a8f46249ea484c68b1a)), closes [noetl/gateway#27](https://github.com/noetl/gateway/issues/27)

## [3.2.0](https://github.com/noetl/gateway/compare/v3.1.0...v3.2.0) (2026-06-04)

### Features

* **sharding:** GET /sharding/preview diagnostic twin endpoint (Phase F R3b-2) ([#26](https://github.com/noetl/gateway/issues/26)) ([d3d4740](https://github.com/noetl/gateway/commit/d3d4740c46a9551f5ad2c401413e253c165184e1)), closes [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/gateway#25](https://github.com/noetl/gateway/issues/25) [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/server#47](https://github.com/noetl/server/issues/47)

## [3.1.0](https://github.com/noetl/gateway/compare/v3.0.0...v3.1.0) (2026-06-04)

### Features

* **sharding:** body-param JSON routing for events endpoints (Phase F R3a-2) ([#24](https://github.com/noetl/gateway/issues/24)) ([d92fd5e](https://github.com/noetl/gateway/commit/d92fd5edbd4a93105feba5a509f7011440b3f9ae)), closes [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/gateway#21](https://github.com/noetl/gateway/issues/21) [noetl/gateway#23](https://github.com/noetl/gateway/issues/23) [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/gateway#21](https://github.com/noetl/gateway/issues/21)

## [3.0.0](https://github.com/noetl/gateway/compare/v2.14.1...v3.0.0) (2026-06-04)

### ⚠ BREAKING CHANGES

* **sharding:** to wire shape or existing routes).

## Wiki update (Rule 2a)

noetl/gateway wiki `configuration` page gains a new "NoETL
shard map (Phase F R3a)" subsection covering the routes
covered + not covered by R3a, the TOML config shape, the
constraints enforced at startup, and the wire-contract
guarantee with the server-side shard_for().  Ships in
lockstep per `wiki-maintenance.md` Rule 2a.

### Features

* **sharding:** gateway-side shard routing infrastructure (Phase F R3a) ([#21](https://github.com/noetl/gateway/issues/21)) ([5f6892e](https://github.com/noetl/gateway/commit/5f6892ee41dd9da7293b1d71954008c624f1038a)), closes [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/server#45](https://github.com/noetl/server/issues/45) [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/gateway#20](https://github.com/noetl/gateway/issues/20) [noetl/ai-meta#49](https://github.com/noetl/ai-meta/issues/49) [noetl/server#45](https://github.com/noetl/server/issues/45)

## [2.14.1](https://github.com/noetl/gateway/compare/v2.14.0...v2.14.1) (2026-05-29)

### Bug Fixes

* **docker:** remove firestore-sidecar venv + orphan config refs after [#18](https://github.com/noetl/gateway/issues/18) ([#19](https://github.com/noetl/gateway/issues/19)) ([ca671ff](https://github.com/noetl/gateway/commit/ca671ff725b55f653f4227fe705fd318286d5b0f)), closes [noetl/ai-meta#26](https://github.com/noetl/ai-meta/issues/26) [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23)

## [2.14.0](https://github.com/noetl/gateway/compare/v2.13.0...v2.14.0) (2026-05-29)

### Features

* **gateway:** remove direct Firestore subscription subsystem ([#18](https://github.com/noetl/gateway/issues/18)) ([d1b5979](https://github.com/noetl/gateway/commit/d1b59798ce6c329c5124e36ac4d45eecfbce518b)), closes [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23) [noetl/ai-meta#25](https://github.com/noetl/ai-meta/issues/25) [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23) [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23) [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23)

## [2.13.0](https://github.com/noetl/gateway/compare/v2.12.0...v2.13.0) (2026-05-29)

### Features

* **sse:** forward calendar.event.touched on the gateway event channel ([#17](https://github.com/noetl/gateway/issues/17)) ([a8f863e](https://github.com/noetl/gateway/commit/a8f863eb4e26a12c3e39753cd9fc1582f6a81a69)), closes [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23) [noetl/ai-meta#25](https://github.com/noetl/ai-meta/issues/25) [noetl/ai-meta#23](https://github.com/noetl/ai-meta/issues/23)

## [2.12.0](https://github.com/noetl/gateway/compare/v2.11.4...v2.12.0) (2026-05-28)

### Features

* **gateway:** expose Auth0 metadata in runtime contract ([#16](https://github.com/noetl/gateway/issues/16)) ([b988b9f](https://github.com/noetl/gateway/commit/b988b9f39bcc0d4e5ad22fd6b88ec9633d31ed62)), closes [#124](https://github.com/noetl/gateway/issues/124) [#124](https://github.com/noetl/gateway/issues/124)

## [2.11.4](https://github.com/noetl/gateway/compare/v2.11.3...v2.11.4) (2026-05-27)

### Bug Fixes

* **sse:** log INFO when synthetic playbook/state send finds client absent ([#15](https://github.com/noetl/gateway/issues/15)) ([aaf6afb](https://github.com/noetl/gateway/commit/aaf6afbf5015097fabb6204f00669fc9dc3631ed))

## [2.11.3](https://github.com/noetl/gateway/compare/v2.11.2...v2.11.3) (2026-05-27)

### Bug Fixes

* **sse:** emit synthetic playbook/state from callback handler ([#14](https://github.com/noetl/gateway/issues/14)) ([3413b8d](https://github.com/noetl/gateway/commit/3413b8d0cdf4a8ce59c77191075b0b42aa667720))

## [2.11.2](https://github.com/noetl/gateway/compare/v2.11.1...v2.11.2) (2026-05-27)

### Bug Fixes

* **playbook_state:** add per-message INFO log + panic surfacing ([#13](https://github.com/noetl/gateway/issues/13)) ([6f9267e](https://github.com/noetl/gateway/commit/6f9267e2c174dd9365092ae1ea3c7a8ff3c91aa8)), closes [#12](https://github.com/noetl/gateway/issues/12) [#120](https://github.com/noetl/gateway/issues/120) [#620](https://github.com/noetl/gateway/issues/620)

## [2.11.1](https://github.com/noetl/gateway/compare/v2.11.0...v2.11.1) (2026-05-27)

### Bug Fixes

* **playbook_state:** extract execution_id from noetl.events subject shape ([#12](https://github.com/noetl/gateway/issues/12)) ([5dc2339](https://github.com/noetl/gateway/commit/5dc2339009d8eca817d929cdac2e1a971ca7818f))

## [2.11.0](https://github.com/noetl/gateway/compare/v2.10.1...v2.11.0) (2026-05-24)

### Features

* **sse:** firestore subscriptions + playbook/state lifecycle frames ([#11](https://github.com/noetl/gateway/issues/11)) ([03b9684](https://github.com/noetl/gateway/commit/03b968405b6f66f55fe0264b3b958613e16003f4))

## [2.10.1](https://github.com/noetl/gateway/compare/v2.10.0...v2.10.1) (2026-05-14)

### Bug Fixes

* **auth:** fail fast and cancel timed-out auth playbooks ([8c777b8](https://github.com/noetl/gateway/commit/8c777b87fb4095d6e332aeb562b039b0bf01977d))

## [2.10.0](https://github.com/noetl/gateway/compare/v2.9.0...v2.10.0) (2026-04-27)

### Features

* align gateway with agent execution contract ([5b5aeb3](https://github.com/noetl/gateway/commit/5b5aeb3cf2b5ffc58e715e28b227cf0188aa2051))

### Bug Fixes

* tighten gateway agent execution contract ([635a4b0](https://github.com/noetl/gateway/commit/635a4b0bb98f829293b860f231ee8ec0d3387dc7))

## [2.9.0](https://github.com/noetl/gateway/compare/v2.8.8...v2.9.0) (2026-03-28)

### Features

* **gateway:** add runtime contract endpoint for cli/ai integration ([d5acf6d](https://github.com/noetl/gateway/commit/d5acf6de4cd0b7a2b1acd0488f38b6d8d2bc3777))

## [2.8.8](https://github.com/noetl/gateway/compare/v2.8.7...v2.8.8) (2026-03-17)

### Bug Fixes

* canonical execute payload and add rerun mutation ([a0af700](https://github.com/noetl/gateway/commit/a0af7000037b0f63b717e7ef088da29ccc384702))
* Update workflows AHM-4252 ([9789fc8](https://github.com/noetl/gateway/commit/9789fc80800197a3e1b39aa1cad3de611f8da5a5))

## 2.8.7 (2026-03-02)

### Bug Fixes

* make release input parsing event-safe ([535723b](https://github.com/noetl/gateway/commit/535723b52577bb36dee1b90401895d302c2ec6ea))
* release workflows on push and semantic auth ([c4a5565](https://github.com/noetl/gateway/commit/c4a5565be2ab8bb27631b22268c3bbc938aece46))
* remove secret expressions from workflow conditions ([e59aa01](https://github.com/noetl/gateway/commit/e59aa018ec71aa0cad8a84b3d73240a8e63180e9))
