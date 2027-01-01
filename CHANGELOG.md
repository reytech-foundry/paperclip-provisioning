# Changelog

All notable changes to this project are documented in this file.

## [1.2.0](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.4...v1.2.0) (2027-01-01)


### Features

* **agentgateway:** declare and authorize exact model aliases ([1353385](https://github.com/reytech-foundry/paperclip-provisioning/commit/1353385b118fcf3681ed972422d55dff24574c8a))
* **agentgateway:** declare and authorize exact model aliases (REYA-445) ([b256d83](https://github.com/reytech-foundry/paperclip-provisioning/commit/b256d83137fb3ef5e584ff0c16756493241c925f))
* **identity:** add single-purpose model-access token and grant contract ([0ba0efe](https://github.com/reytech-foundry/paperclip-provisioning/commit/0ba0efe25a6a5955739e15dbc81a9b6fd9c748d5))
* **identity:** add single-purpose model-access token and grant contract ([6ffd01a](https://github.com/reytech-foundry/paperclip-provisioning/commit/6ffd01a9c8ab7450da46a5247a9aeb5ec350cfbf))
* **opencode:** enroll managed models across adapter and provisioning ([560214f](https://github.com/reytech-foundry/paperclip-provisioning/commit/560214fdd08b338d2b46278ec4981fca683651ce))
* **opencode:** enroll managed models across adapter and provisioning (REYA-446) ([8f889a3](https://github.com/reytech-foundry/paperclip-provisioning/commit/8f889a30ac942630de00edfe912f887df6a2c1cd))
* **production:** add P1 production rollout package ([34044e6](https://github.com/reytech-foundry/paperclip-provisioning/commit/34044e603efba53b7481156133f6c8f3ffa0bc77))
* **production:** add P1 production rollout package ([20f5215](https://github.com/reytech-foundry/paperclip-provisioning/commit/20f52151c37d2a6461a663cdd6b8938c765fb5db))
* **production:** bind P4 readiness inputs and final render (REYA-560) ([ce42c65](https://github.com/reytech-foundry/paperclip-provisioning/commit/ce42c65f191514a62337b5a2d45a8632c1acd0a0))
* **production:** bind P4 readiness inputs for REYA-560 ([f77ebec](https://github.com/reytech-foundry/paperclip-provisioning/commit/f77ebec919a8aa1da0b286e97f5c1b866e90eb63))
* **provisioning:** verify pinned runtime tools against the lock ([b767749](https://github.com/reytech-foundry/paperclip-provisioning/commit/b767749575ecbc9679437e5c1b1a1a9d72667084))
* **provisioning:** verify pinned runtime tools against the lock (REYA-588) ([b2c9d3c](https://github.com/reytech-foundry/paperclip-provisioning/commit/b2c9d3ccdd2b71814a2d15b82dc679ecfc20862d))
* **security:** add future-change publication gate (REYA-591) ([1f19cfc](https://github.com/reytech-foundry/paperclip-provisioning/commit/1f19cfc018921506bbe3a08da56617079ded7a9b))
* **security:** add public repository publication gate (REYA-591) ([a972028](https://github.com/reytech-foundry/paperclip-provisioning/commit/a972028325bc85b0b2744ab61a72017fe6287541))
* **security:** add publication gate step to checks (REYA-591) ([50b9830](https://github.com/reytech-foundry/paperclip-provisioning/commit/50b98306e809e9b251a9436beabaf8405fd42a50))
* **security:** wire publication gate secret into CI (REYA-591) ([10f94a3](https://github.com/reytech-foundry/paperclip-provisioning/commit/10f94a39855480ed485970cdfa220a60d279f0b8))


### Bug Fixes

* **agentgateway:** combine public and staging CA roots in staging trust bundle ([2c99b71](https://github.com/reytech-foundry/paperclip-provisioning/commit/2c99b714f27e7c31f0c18c981ca07d613b6bfe24))
* **agentgateway:** combine public and staging CA roots in staging trust bundle ([56dfe1e](https://github.com/reytech-foundry/paperclip-provisioning/commit/56dfe1e4a1bc18063b595ab96469bc71a9ed6f17))
* **agentgateway:** correct governance token assertion Jinja syntax (REYA-578) ([77dd6c0](https://github.com/reytech-foundry/paperclip-provisioning/commit/77dd6c0236472b3d7646635e74308cdb6bc5fd9e))
* **agentgateway:** correct governance token assertion Jinja syntax (REYA-578) ([746a60e](https://github.com/reytech-foundry/paperclip-provisioning/commit/746a60e78e47d90abceb62275a3213cb97d8c63c))
* **canary:** raise post-migration architect tool-stream output cap ([8ff7659](https://github.com/reytech-foundry/paperclip-provisioning/commit/8ff76599183934ca84ad0e1042ee49e30ad3f9f1))
* **canary:** raise post-migration architect tool-stream output cap ([59ab095](https://github.com/reytech-foundry/paperclip-provisioning/commit/59ab095fa11b2a2a943023bfd065af300c95f2b8))
* **ci:** install pinned Ansible deps with --no-deps in promotion ([57cc418](https://github.com/reytech-foundry/paperclip-provisioning/commit/57cc41862eb61ae1d5d02496aaafa6ae47f31197))
* **ci:** install pinned Ansible deps with --no-deps in release ([832dcc4](https://github.com/reytech-foundry/paperclip-provisioning/commit/832dcc47a92e865f1c826af9d9aaa7752a1e2ba0))
* **company-export:** accept empty binding option defaults in bootstrap CLI ([c35de3b](https://github.com/reytech-foundry/paperclip-provisioning/commit/c35de3bb631bae1a6e55d4ea86110b35a55367ef))
* **company-export:** accept empty binding option defaults in bootstrap CLI (REYA-578) ([986de47](https://github.com/reytech-foundry/paperclip-provisioning/commit/986de474c4f0dd6284fd151a375df1cb44a57cc9))
* **company-export:** pass base64 agent bindings in plan phase (REYA-578) ([3174f23](https://github.com/reytech-foundry/paperclip-provisioning/commit/3174f23b1260d83323c4ba9b3777929dc6dcfd5f))
* **company-export:** pass base64 agent bindings in plan phase (REYA-578) ([155b404](https://github.com/reytech-foundry/paperclip-provisioning/commit/155b40459cb02eb5406b1a31605d2e51f02c9083))
* **company-export:** pass required company name and work dir in apply phase (REYA-578) ([ca2e8e6](https://github.com/reytech-foundry/paperclip-provisioning/commit/ca2e8e60e5e2ac186ea5cced1391158ff7bbe8ed))
* **company-export:** pass required company name and work dir in apply phase (REYA-578) ([f8fbf2a](https://github.com/reytech-foundry/paperclip-provisioning/commit/f8fbf2aba5f33e74bf5ac6653d2b33f8662f6ca2))
* **company-export:** reconcile imported agent instruction bundles (REYA-578) ([980b5a2](https://github.com/reytech-foundry/paperclip-provisioning/commit/980b5a27d3fc330ce4679d65ef0ffea6594a1367))
* **company-export:** reconcile imported agent instruction bundles (REYA-578) ([eb23d92](https://github.com/reytech-foundry/paperclip-provisioning/commit/eb23d924842de218bb803c4318833c2e4468c37b))
* **company-export:** surface sanitized errors and stage secrets in files (REYA-578) ([d4fa4a0](https://github.com/reytech-foundry/paperclip-provisioning/commit/d4fa4a0c5dae0370d18990f9a79ee985135c671e))
* **company-export:** surface sanitized validation errors and stage secrets in files ([5d47422](https://github.com/reytech-foundry/paperclip-provisioning/commit/5d47422b1354d58b808e2a51f291bc7697d51677))
* **components:** allow unpublished staged helper in contract check ([e9c36ad](https://github.com/reytech-foundry/paperclip-provisioning/commit/e9c36adca4e807c2ff7e93e80ba32bf256e740bc))
* **components:** consume locked helper package in promotion checks ([515a9d6](https://github.com/reytech-foundry/paperclip-provisioning/commit/515a9d60bd54d2863d00c68aacd398b10b59a92f))
* **components:** consume locked helper package in promotion checks ([ff67085](https://github.com/reytech-foundry/paperclip-provisioning/commit/ff670853a9d22cc0d91b3a1648f365b4f22176ff))
* **components:** promote adapter 1.1.1 and helper 1.1.0 ([3070288](https://github.com/reytech-foundry/paperclip-provisioning/commit/3070288e13aed03b791773c21cfe88e7130c018d))
* **components:** promote adapter 1.1.1 and helper 1.1.0 ([71ead8a](https://github.com/reytech-foundry/paperclip-provisioning/commit/71ead8ad0bdbd708215a4917f46505a00b9dd4a1))
* **components:** promote adapter 1.1.4 and helper 1.1.2 ([4c11a6f](https://github.com/reytech-foundry/paperclip-provisioning/commit/4c11a6f34b6850815af6055870632f2682e09496))
* **components:** promote adapter 1.1.4 and helper 1.1.2 ([044001d](https://github.com/reytech-foundry/paperclip-provisioning/commit/044001d62e35eb86e3f45954703d06a77f770f7d))
* **components:** promote adapter 1.1.4 and helper 1.1.2 ([#67](https://github.com/reytech-foundry/paperclip-provisioning/issues/67)) ([4c11a6f](https://github.com/reytech-foundry/paperclip-provisioning/commit/4c11a6f34b6850815af6055870632f2682e09496))
* **components:** promote adapter 1.3.0 and helper 1.1.2 ([f6090a7](https://github.com/reytech-foundry/paperclip-provisioning/commit/f6090a79d68d96e99ed86f8864855754d58d0068))
* **components:** promote adapter 1.3.0 and helper 1.1.2 ([d98dd25](https://github.com/reytech-foundry/paperclip-provisioning/commit/d98dd254198f7e18c42e8f18bb0948dc217363c3))
* **components:** redact rollout admin email literal and sync evidence hash (REYA-621) ([58597fa](https://github.com/reytech-foundry/paperclip-provisioning/commit/58597fa448ae6cd0151185ed6c207f95318cb08b))
* **components:** skip helper contract fetch for unpublished staged release ([3fbaaa1](https://github.com/reytech-foundry/paperclip-provisioning/commit/3fbaaa152536bfd45449cfba1cd0185a3174b5f0))
* **components:** sync locked bundle fixtures during promotion ([dc611ff](https://github.com/reytech-foundry/paperclip-provisioning/commit/dc611ffcdba3fb149f68326c5b7fd271ca29f5d3))
* **components:** sync locked bundle fixtures during promotion ([dfc0b52](https://github.com/reytech-foundry/paperclip-provisioning/commit/dfc0b5218a6c02c6aae3a4da49af3cfefb7b86fb))
* **components:** sync locked bundle fixtures during promotion ([765f40d](https://github.com/reytech-foundry/paperclip-provisioning/commit/765f40d7785bff450b8fe06b8d2311f9565eaee5))
* **deps:** bump cryptography from 45.0.7 to 51.0.1 in /requirements ([8c4d84d](https://github.com/reytech-foundry/paperclip-provisioning/commit/8c4d84d918ca1065cf2fe1e06524e819d1df766b))
* **deps:** correct host-free guard copy and ci doc wrapping ([aa23dd3](https://github.com/reytech-foundry/paperclip-provisioning/commit/aa23dd36712670e99042f1ba7deffd92e709c74d))
* **deps:** correct mutable_url tamper case key path ([9461654](https://github.com/reytech-foundry/paperclip-provisioning/commit/9461654b585639546757e6fcf5ec6616b6b4de4a))
* **deps:** pin Ansible collections and roles to Git commits (REYA-527) ([548300c](https://github.com/reytech-foundry/paperclip-provisioning/commit/548300c040cfee99b97b5c451ccadb61ce86dce7))
* **deps:** pin Ansible collections and roles to Git commits (REYA-527) ([8591568](https://github.com/reytech-foundry/paperclip-provisioning/commit/85915687622b172c02c42e0c864c6f566572aae6))
* **deps:** require --no-deps and add requirements pinning guard ([3bfe052](https://github.com/reytech-foundry/paperclip-provisioning/commit/3bfe052d5c0fa6773142df67f82d72a43e8e2bc1))
* **deps:** restore tamper case source key in host-free script ([f0fe4c5](https://github.com/reytech-foundry/paperclip-provisioning/commit/f0fe4c507f9c3a142cf32a971781eb1b4e56d6fb))
* **gateway:** include governance tokens in credential validation (REYA-578) ([bab2256](https://github.com/reytech-foundry/paperclip-provisioning/commit/bab2256e321d67605332b5f3608af08289e3b48c))
* **gateway:** include governance tokens in credential validation (REYA-578) ([bf2c887](https://github.com/reytech-foundry/paperclip-provisioning/commit/bf2c8871b88f57c88a66f57f95cfc20fe060ab53))
* **keycloak:** reconcile stale llm.infer optional scope on feature-off ([7676d7c](https://github.com/reytech-foundry/paperclip-provisioning/commit/7676d7c55a8c5d537f91d7484d86b0e917a568a6))
* **keycloak:** reconcile stale llm.infer optional scope on feature-off ([7e32709](https://github.com/reytech-foundry/paperclip-provisioning/commit/7e327093c687ca58625ee224fa97161c4be7988e))
* **llm:** raise bridge request timeout for model responses (REYA-578) ([d17b038](https://github.com/reytech-foundry/paperclip-provisioning/commit/d17b03804c72b08ac953693f8cb90d54edc94292))
* **lock:** pin adapter 1.3.1 and helper 1.2.0 (REYA-578) ([7c3d714](https://github.com/reytech-foundry/paperclip-provisioning/commit/7c3d71445f05b46f37b404fc376ed7b9f3ad0f73))
* **lock:** pin adapter 1.3.1 and helper 1.2.0 (REYA-578) ([838a6c6](https://github.com/reytech-foundry/paperclip-provisioning/commit/838a6c606beb717652c9cad2bc02e3bc074198f7))
* **models:** accept inherited environment in state verification (REYA-578) ([4c3057e](https://github.com/reytech-foundry/paperclip-provisioning/commit/4c3057e085e4fd1b36a73c67769d5b1f9456cb3b))
* **models:** declare managed gateway aliases in Paperclip environment (REYA-578) ([2cf7939](https://github.com/reytech-foundry/paperclip-provisioning/commit/2cf79391ea9fefecd6a8b880925ae3bf77d7d91f))
* **models:** expose gateway aliases in the Paperclip model picker (REYA-578) ([ec6f0b8](https://github.com/reytech-foundry/paperclip-provisioning/commit/ec6f0b83d24436f67aed4c3d812de9d839dbb3c0))
* **models:** keep agents on instance default environment for model picker (REYA-578) ([8ce0e56](https://github.com/reytech-foundry/paperclip-provisioning/commit/8ce0e56244e9d8d48f7ae8d8a08130a33cd2e4ca))
* **models:** preserve inherited environment on rollback (REYA-578) ([6377600](https://github.com/reytech-foundry/paperclip-provisioning/commit/637760098e29a614bf7d31579762d12fe60bf27e))
* **opencode:** harden model enrollment tests, extension, precedence (REYA-451) ([d708979](https://github.com/reytech-foundry/paperclip-provisioning/commit/d7089793e0dc8684f7bea886cb0b6fb090ebbeb1))
* **podman:** run runtime image verification from a traversable working directory (REYA-578) ([178b811](https://github.com/reytech-foundry/paperclip-provisioning/commit/178b81181a11a30ca8a88149d428da3f6fc1183f))
* **podman:** run runtime image verification from a traversable working directory (REYA-578) ([8c24cf8](https://github.com/reytech-foundry/paperclip-provisioning/commit/8c24cf86b01efe1c72806267befe23a6574daf8e))
* **production:** correct adapter file-artifact attestation URL (REYA-562) ([5338940](https://github.com/reytech-foundry/paperclip-provisioning/commit/53389403b2839aba2d136302ab05d54013906c2f))
* **production:** fail closed canary phases and guard restricted_egress (REYA-568) ([e068d7d](https://github.com/reytech-foundry/paperclip-provisioning/commit/e068d7dbe97eae617f0614f5d64fa6bc01ec2348))
* **production:** order role guards before block for ansible-lint (REYA-568) ([8dec8ae](https://github.com/reytech-foundry/paperclip-provisioning/commit/8dec8aeba5b1542e03065bd3a3a89f2a1dc35c31))
* **production:** repair company_import guard and canary tool request (REYA-568) ([8a5029e](https://github.com/reytech-foundry/paperclip-provisioning/commit/8a5029e76549722f505ae8367145c29d19923745))
* **production:** repair company_import guard and canary tool request (REYA-568) ([059289f](https://github.com/reytech-foundry/paperclip-provisioning/commit/059289f9ae2dca8d17165af157e8c83cd0af1e57))
* **profile:** accept scalar Keycloak audience for LLM token profile ([a787409](https://github.com/reytech-foundry/paperclip-provisioning/commit/a787409f99d13a908075cfdda4aa96f01605f4c3))
* **profile:** accept scalar Keycloak audience for LLM token profile ([0a4b471](https://github.com/reytech-foundry/paperclip-provisioning/commit/0a4b471d7aa4acbc181c41ce2e92de81ccfc304f))
* **profile:** provision namespace attribute via fresh-realm user profile API ([06e4a5d](https://github.com/reytech-foundry/paperclip-provisioning/commit/06e4a5d0cbd34911fc2afb94561c69b42064ca6c))
* **profile:** provision namespace attribute via fresh-realm user profile API ([19ce964](https://github.com/reytech-foundry/paperclip-provisioning/commit/19ce96494a02367d2fa4d8d6ac4f023d150e45a7))
* **quality:** close pre-V-1 gate review findings (REYA-593) ([163d2c1](https://github.com/reytech-foundry/paperclip-provisioning/commit/163d2c1e689d2c81d051ae50b5f2f25b998c0452))
* **rollout:** refresh render evidence bridge hashes for 60s timeout (REYA-641) ([36ab370](https://github.com/reytech-foundry/paperclip-provisioning/commit/36ab3702042eab991b6c3a895282f5fea8b5f099))
* **rollout:** regenerate evidence for unchanged inventory file (REYA-641) ([d679c5c](https://github.com/reytech-foundry/paperclip-provisioning/commit/d679c5c0dd3177547bd0fd318dd785b06b5b99c5))
* **security:** redact sensitive paths and skip merge commits in publication gate (REYA-591) ([e74ae4d](https://github.com/reytech-foundry/paperclip-provisioning/commit/e74ae4d667c88164f3b3584d6f3b3bf14de10a91))
* **security:** remove sensitive-name taint from scan and receipt paths (REYA-589) ([bcb4516](https://github.com/reytech-foundry/paperclip-provisioning/commit/bcb4516d922912e990fb382a94419bad854b0108))
* **test:** require TLS 1.2 in staging trust bundle handshake test ([4abc923](https://github.com/reytech-foundry/paperclip-provisioning/commit/4abc92382ab4d4b157191a0062326a9341e02a2f))


### Reverts

* **rollout:** drop tenant-bound inventory-fragment comment edits (REYA-641) ([7e7632c](https://github.com/reytech-foundry/paperclip-provisioning/commit/7e7632c6e353a15e55ac98fab5658e9dbdd56a46))


### Documentation

* document Git-pinned Ansible dependencies and pin bumps ([4ecc12b](https://github.com/reytech-foundry/paperclip-provisioning/commit/4ecc12b6f853d68b7cfc273a38d016998b3da768))


### Code Refactoring

* **security:** drop publication denylist secret for built-in tenant rules (REYA-591) ([6c7f9fb](https://github.com/reytech-foundry/paperclip-provisioning/commit/6c7f9fb55bef4eeaa245cdaaa5ccc3b81c669ce4))


### Tests

* **agentgateway:** guard Ansible assert Jinja syntax host-free (REYA-578) ([5d2ebd5](https://github.com/reytech-foundry/paperclip-provisioning/commit/5d2ebd56dfba672dca7bde65480930aef114df9e))
* **company-export:** add regression test for default binding options (REYA-578) ([f8b7859](https://github.com/reytech-foundry/paperclip-provisioning/commit/f8b785968b296a035d9c1566d438331224df6f7c))
* **company-export:** keep host-free suite unchanged apart from new CLI test (REYA-578) ([9c7b1a5](https://github.com/reytech-foundry/paperclip-provisioning/commit/9c7b1a551b9844c002785b4e52792696a2e65222))
* **company-export:** run CLI wrapper tests in the host-free suite (REYA-578) ([5a89673](https://github.com/reytech-foundry/paperclip-provisioning/commit/5a896733f896622bdb53afd9462fb50bf3ff22bb))
* **models:** cover declared gateway alias catalog and inherited environment (REYA-578) ([6231add](https://github.com/reytech-foundry/paperclip-provisioning/commit/6231add52a1341de672d937894cbcc9ed590f444))
* **qualification:** add fixed synthetic canary manifest, fixtures and docs checks (REYA-447) ([37684a5](https://github.com/reytech-foundry/paperclip-provisioning/commit/37684a5212a29332000d22b8e18cb39640e2a0d5))
* **qualification:** add fixed synthetic canary manifest, fixtures and docs checks (REYA-447) ([e0caf90](https://github.com/reytech-foundry/paperclip-provisioning/commit/e0caf90970ad6df0ee6ed2fa57c623ca8c531f11))
* **quality:** add cross-repo host-free acceptance harness (REYA-589) ([a6bcb76](https://github.com/reytech-foundry/paperclip-provisioning/commit/a6bcb769bce80c5e08b5c48da3e3fb0e1d26f7ad))
* **quality:** add cross-repo host-free acceptance harness for generic contracts (REYA-589, GAP-11) ([9d98cc2](https://github.com/reytech-foundry/paperclip-provisioning/commit/9d98cc2d0e9b824ae90a25569c5d6fd5d50154a1))
* **quality:** add host-free pre-V-1 gate for disposable-host runbook (REYA-593) ([5d189c5](https://github.com/reytech-foundry/paperclip-provisioning/commit/5d189c544f9c053f4f54a125ef4f5f0abaa2fbc8))
* **quality:** add host-free pre-V-1 gate for disposable-host runbook (REYA-593) ([552ad50](https://github.com/reytech-foundry/paperclip-provisioning/commit/552ad50e7cebab57c0e8c01277ce13138d35bef3))


### Continuous Integration

* fix mutable_url tamper case and run model catalog tests (REYA-578) ([928e846](https://github.com/reytech-foundry/paperclip-provisioning/commit/928e84672fe36694bcc9974579ad6b80fe5351a8))
* run declared gateway model catalog tests (REYA-578) ([37aec4e](https://github.com/reytech-foundry/paperclip-provisioning/commit/37aec4e0e55cba5f4bae19d19735c9749484a5bb))
* **security:** remove publication denylist secret handoff (REYA-591) ([d1aca8a](https://github.com/reytech-foundry/paperclip-provisioning/commit/d1aca8aff3088923372fbef7b5c12f3d01baba26))


### Miscellaneous Chores

* **deps:** bump actions/checkout from 4.2.2 to 7.0.1 ([27c092d](https://github.com/reytech-foundry/paperclip-provisioning/commit/27c092d38d35cb5aa583d71d907c3b2066ddc49d))
* **deps:** bump actions/checkout from 4.2.2 to 7.0.1 ([98d769c](https://github.com/reytech-foundry/paperclip-provisioning/commit/98d769c1162717fdc49abb99497adbc8bcccb598))
* **deps:** bump actions/setup-python from 5.6.0 to 7.1.0 ([e0c7426](https://github.com/reytech-foundry/paperclip-provisioning/commit/e0c7426d4b3c11f7674b1d1205a175ba7f53de84))
* **provisioning:** integrate GAP dependency contracts for GAP-11 acceptance ([96806e2](https://github.com/reytech-foundry/paperclip-provisioning/commit/96806e24aafa17439a7c6d7beb033fa1276c1719))

## [1.1.4](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.3...v1.1.4) (2026-12-22)


### Bug Fixes

* **verify:** keep tokens and assertions out of process arguments ([51f5d28](https://github.com/reytech-foundry/paperclip-provisioning/commit/51f5d283c346056f9e3cf0a6b1973114cf1adac7))
* **verify:** keep tokens and assertions out of process arguments ([0638ae4](https://github.com/reytech-foundry/paperclip-provisioning/commit/0638ae4b863a36ae88dc9f4e9f9060629cf3dc1c))


### Tests

* **verify:** pin TLS 1.2 minimum for local HTTPS fixture ([93194a3](https://github.com/reytech-foundry/paperclip-provisioning/commit/93194a3153f9e702b9311fdd81e14711b7ad5f2c))
* **verify:** use secure TLS defaults for local HTTPS fixture ([6f28710](https://github.com/reytech-foundry/paperclip-provisioning/commit/6f28710814903af5cacaab83ded4651a3d672913))

## [1.1.3](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.2...v1.1.3) (2026-12-22)


### Bug Fixes

* **agentgateway:** pass env secrets to validate-only run ([6ffc645](https://github.com/reytech-foundry/paperclip-provisioning/commit/6ffc645b3fbf72b0a387e89651e56c1eadd72c5d))
* **agentgateway:** pass env secrets to validate-only run ([d85bd95](https://github.com/reytech-foundry/paperclip-provisioning/commit/d85bd956d11c284e40b3577e6a09bcd9473941cf))

## [1.1.2](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.1...v1.1.2) (2026-12-22)


### Bug Fixes

* **realms:** make normalization output contract survive merged PTY streams ([99d7317](https://github.com/reytech-foundry/paperclip-provisioning/commit/99d731728ed991dc2990440a220e7c016fb31988))
* **realms:** make normalization output contract survive merged PTY streams ([b039ff8](https://github.com/reytech-foundry/paperclip-provisioning/commit/b039ff8915a303d6584deb9ccaaaa584cdcaeb7a))

## [1.1.1](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.0...v1.1.1) (2026-12-22)


### Bug Fixes

* **provisioning:** pass controller-local lock and CA inputs safely ([b814d96](https://github.com/reytech-foundry/paperclip-provisioning/commit/b814d96f101faa76f2f8fdbe81c4247949debad5))
* **provisioning:** pass controller-local lock and CA inputs safely ([4a3dc68](https://github.com/reytech-foundry/paperclip-provisioning/commit/4a3dc681847a77ba60c406ee3e468522ecb2b374))
* **realms:** make normalize_realms.py self-contained for Ansible script ([233a659](https://github.com/reytech-foundry/paperclip-provisioning/commit/233a6598737034ac367bafa3871b100dcd1cb7ca))
* **realms:** make normalize_realms.py self-contained for Ansible script ([d325be4](https://github.com/reytech-foundry/paperclip-provisioning/commit/d325be4b6936ea74ef4f7f75039524829be1bd22))

## [1.1.0](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.9...v1.1.0) (2026-12-21)


### Features

* **realms:** add declarative realm, role, and agent schema ([dc9316d](https://github.com/reytech-foundry/paperclip-provisioning/commit/dc9316dc0f45bdd2320f52324c07b653809c13c7))
* **realms:** wire per-realm enrollment, staging, and gateway validation ([5c2e63b](https://github.com/reytech-foundry/paperclip-provisioning/commit/5c2e63ba89ea337ac6e858153675cb5760b15583))
* **realms:** wire per-realm enrollment, staging, and gateway validation ([985a1cc](https://github.com/reytech-foundry/paperclip-provisioning/commit/985a1cc90905d22f565b3867642a812eb5891fd7))


### Bug Fixes

* **verify:** normalize realm model before read-only verification ([7485482](https://github.com/reytech-foundry/paperclip-provisioning/commit/7485482676d0501ea8bdf6dcd85d25561e50e3d2))


### Miscellaneous Chores

* **lint:** annotate cross-role realm model fact for ansible-lint ([7a3adfd](https://github.com/reytech-foundry/paperclip-provisioning/commit/7a3adfd74e0ac97b201192e75334cdd61da2891d))

## [1.0.9](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.8...v1.0.9) (2026-12-21)


### Bug Fixes

* **components:** promote adapter 1.0.5 and helper 1.0.1 ([7e4fee7](https://github.com/reytech-foundry/paperclip-provisioning/commit/7e4fee704fcd53d63d7d533e5e490faed58b75a9))
* **components:** promote adapter 1.0.5 and helper 1.0.1 ([021f7c3](https://github.com/reytech-foundry/paperclip-provisioning/commit/021f7c3702ee18534852066dc23b3547bbe38ba7))
* **tests:** keep promoted bundle fixture byte-identical ([f2bf6a0](https://github.com/reytech-foundry/paperclip-provisioning/commit/f2bf6a03b1eb654b2326f402245ca24ad42383cb))

## [1.0.8](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.7...v1.0.8) (2026-12-21)


### Bug Fixes

* **bridge:** reconcile helper bridge config and netns keep-id ([193b03f](https://github.com/reytech-foundry/paperclip-provisioning/commit/193b03fc69555f19357c403d7f3d0d3e60bd343a))
* **bridge:** reconcile helper bridge config and netns keep-id ([77aae2a](https://github.com/reytech-foundry/paperclip-provisioning/commit/77aae2a1743abe86ebd308713eec383f93bbd926))

## [1.0.7](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.6...v1.0.7) (2026-12-21)


### Bug Fixes

* **rollback:** activate staged adapter before re-upgrade environment PATCH ([6c1cd59](https://github.com/reytech-foundry/paperclip-provisioning/commit/6c1cd590befca4923c886792168d1e1e3a7f7e1b))
* **rollback:** activate staged adapter before re-upgrade environment PATCH ([cbc16c3](https://github.com/reytech-foundry/paperclip-provisioning/commit/cbc16c333d2ae3447edd261ac9ccc86a5ab6601e))

## [1.0.6](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.5...v1.0.6) (2026-12-21)


### Bug Fixes

* **rollback:** activate previous adapter across image digests and make rollback atomic ([73287e2](https://github.com/reytech-foundry/paperclip-provisioning/commit/73287e210c63e5e3382b76e138c07c1272d15589))
* **rollback:** activate previous adapter across image digests and make rollback atomic ([aa26f1e](https://github.com/reytech-foundry/paperclip-provisioning/commit/aa26f1e07f022d17371b6d69ab87a834ea75e725))

## [1.0.5](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.4...v1.0.5) (2026-12-21)


### Bug Fixes

* **tests:** handle legacy Cosign artifacts in tampered-mirror suite ([52e6307](https://github.com/reytech-foundry/paperclip-provisioning/commit/52e63074a6ab7a89bbe5e59098f2f102f474dccb))
* **tests:** handle legacy Cosign artifacts in tampered-mirror suite ([b91270c](https://github.com/reytech-foundry/paperclip-provisioning/commit/b91270cac05ea0a47a87904f6619022ac82624dc))

## [1.0.4](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.3...v1.0.4) (2026-12-20)


### Bug Fixes

* **cosign:** pin installer cosign v2.5.2 for legacy image signatures ([#31](https://github.com/reytech-foundry/paperclip-provisioning/issues/31)) ([5001d04](https://github.com/reytech-foundry/paperclip-provisioning/commit/5001d045399f31781f96227569b01ebff92b0b29))

## [1.0.3](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.2...v1.0.3) (2026-12-20)


### Bug Fixes

* **components:** promote adapter 1.0.4 and helper 1.0.1 ([6c55c69](https://github.com/reytech-foundry/paperclip-provisioning/commit/6c55c697bbbaa99d3379af56beda974ddbd6416f))
* **components:** promote adapter 1.0.4 and helper 1.0.1 ([bbff0a6](https://github.com/reytech-foundry/paperclip-provisioning/commit/bbff0a6edd03ac48be23e04ccd42970d458ce970))

## [1.0.2](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.1...v1.0.2) (2026-12-20)


### Documentation

* **release:** document GITHUB_TOKEN GHCR read path for promotion ([7c646a0](https://github.com/reytech-foundry/paperclip-provisioning/commit/7c646a0e62db438eb097825763b8d2cf45810b49))


### Continuous Integration

* expose required reusable check names on pull requests ([c4acc1e](https://github.com/reytech-foundry/paperclip-provisioning/commit/c4acc1e34b0caca9da782975b3f7658343d76f61))


### Miscellaneous Chores

* **ci:** read GHCR image with workflow token in adapter promotion ([1e7556f](https://github.com/reytech-foundry/paperclip-provisioning/commit/1e7556fe1688fb062e6ad83831b79a460623ba9b))
* **ci:** use GITHUB_TOKEN packages:read for GHCR in adapter promotion ([62a6b51](https://github.com/reytech-foundry/paperclip-provisioning/commit/62a6b517e7a2ab7feab5358ef5610dbd55dd51ca))

## [1.0.1](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.0...v1.0.1) (2026-12-20)


### Bug Fixes

* **release:** use host-relative adapter signer workflow ([e94f526](https://github.com/reytech-foundry/paperclip-provisioning/commit/e94f5267abe82685b790a3df297eeb4e9cd27069))
* **release:** use host-relative attestation signer workflow ([5ef1d39](https://github.com/reytech-foundry/paperclip-provisioning/commit/5ef1d39439b0771a0faefb0ce3fe9f5558911817))
* **release:** use host-relative attestation signer workflows ([57d5afb](https://github.com/reytech-foundry/paperclip-provisioning/commit/57d5afb88f50e6d8e900249190c373dccbd9ba55))
* **release:** use host-relative attestation signer workflows ([9668f74](https://github.com/reytech-foundry/paperclip-provisioning/commit/9668f74f560671a82bc56bf8c082a8d55327ce2a))

## 1.0.0 (2026-12-20)


### Features

* **components:** add adapter release promotion receiver with atomic lock PR ([bf25cfe](https://github.com/reytech-foundry/paperclip-provisioning/commit/bf25cfe5294e92b91e4541bfe6292d196d7d2488))
* **release:** add Release Please workflow ([3b0bbcd](https://github.com/reytech-foundry/paperclip-provisioning/commit/3b0bbcd5edfaea800e45cbf991d67f16369e6cd2))
* **release:** expand required checks for host-free, release, lint, archive and scan gates ([6ede904](https://github.com/reytech-foundry/paperclip-provisioning/commit/6ede90420917915548005ca7613ab73224d576a4))
* **release:** implement provisioning release pipeline and component promotion ([95fdd78](https://github.com/reytech-foundry/paperclip-provisioning/commit/95fdd78f418d348244b2d54a4f0a1b5a3a3393cf))
* **release:** implement provisioning release pipeline and component promotion ([6a60106](https://github.com/reytech-foundry/paperclip-provisioning/commit/6a60106b2fcf1b0fd32f4f6f9b175e7a89af2986))
* **release:** implement tag-driven three-asset draft pipeline with provenance and readback ([adbec01](https://github.com/reytech-foundry/paperclip-provisioning/commit/adbec019f2756457f16c0a010d379d762c806823))


### Documentation

* add architecture and security model diagrams ([0be69f8](https://github.com/reytech-foundry/paperclip-provisioning/commit/0be69f8c5b28c0e0b3ccdbb5caeb2c4f489815b4))


### Miscellaneous Chores

* **release:** establish release-automation foundation ([62d87cc](https://github.com/reytech-foundry/paperclip-provisioning/commit/62d87cc9e193e06ebba07e9562fc9dbd027ce87b))
* **release:** establish release-automation foundation ([2689966](https://github.com/reytech-foundry/paperclip-provisioning/commit/2689966ae34fc70d06e7f38e139de818d97f09d6))

## v1.0.0 - 2026-12-17

### Added

- Simplifies provisioning around one installation entry point: `playbooks/install.yml`.
- Rootless Podman environment driver, signed-JWT Profile-A enrollment, explicit Podman defaults and verification helper.
- Release lock (`components.lock.yml`) with pinned adapter, runtime image and helper provenance.
- Neutral inventory/vault examples, staging TLS default with production opt-in, and public documentation.
- Public host-free checks and no-clobber release workflows with tag/source/version agreement.
- Fail-closed declared-agent and Agentgateway readiness verification, including negative fixtures.
- Side-by-side versioned upgrade and rollback procedure with enrollment cleanup.
- Fixes clean-target quick-start collection discovery by installing pinned
  collections into the default user path instead of project-relative `./collections`.
- Installs pinned cosign with SHA-256 verification in provisioning and documents
  `python3-venv` and cosign prerequisites for clean Ubuntu 24.04 hosts.
- Reuses the distribution AppArmor profile for Podman instead of attaching a
  second profile to the same binary, which left `/usr/bin/podman` unconfined and
  caused rootless overlay mounts and `podman info` to fail under Ubuntu 24.04
  unprivileged-userns restrictions; stale managed profiles are unloaded and removed.
- Persists staged per-agent credentials, JWKS and CA/config state across
  `paperclip.service` restarts and reboots via persistent bind mounts from
  `/var/lib/paperclip/runtime/` and a boot-time tmpfiles rule, keeping the
  second `install.yml` run idempotent and eliminating key/client drift.
- Fixes Agentgateway config rendering for non-empty `agentgateway_mcp_targets`
  under Ansible's `trim_blocks` template defaults, and flushes pending
  Agentgateway restarts before the readiness check so changed environment
  secrets are loaded.
- Enforces the Profile-A token `exp` boundary through the Agentgateway
  authorization rule (`request.startTime < timestamp(jwt.exp)`) to eliminate
  the pinned v1.6.0 library's 60-second expiry leeway, adds host-free template
  assertions and a real-service `exp+1s` rejection check in `verify.yml`.
- Wires the optional `restricted_egress` provider config from inventory
  (`restrictedEgress` nested object), installs and documents the operator-owned
  policy gate, nftables policy, allowlisting proxy, per-attempt bridge/netns and
  token helpers and narrow sudoers grant, validates the rendered config against
  the adapter schema, and adds host-free `none`/`restricted_egress` render and
  invalid-config fail-closed tests while leaving the default `none` path
  unchanged.
- Makes `attempt-bridge.sh destroy` deterministic and idempotent across already
  removed/busy namespace and veth state, so probe release/failure cleanup cannot
  strand a `pc-eg-*` bridge. Installer reconciliation now safely recovers stale
  attempt bridges/tokens and recorded `pending_cleanup` leases before probing.
- Restricts external `egress_allowlist` ports to `443` in `prepare_config.py`
  and fails closed on non-443 external ports in both prepared and loaded proxy
  config, matching the nftables `proxy_output` backstop.
- Fixes per-agent credential activation binds for saved Paperclip agents:
  provisioning resolves or creates each declared Paperclip agent before staging,
  writes a verified inventory-slug-to-UUID `agent-map.json`, and stages
  `/run/paperclip/agents/<agentUuid>/{config,secrets}` so Paperclip's saved
  agent UUID passed as the lease `agentId` binds exactly that agent's own
  config/secrets read-only while unstaged/foreign agents still fail closed.
  Missing agents are created unbound and bound only after staging, and
  verification/rollback read the verified UUID map. Adds host-free regression
  coverage for the create argv binds and idempotent agent resolution.
- Keeps pre-staging initial Paperclip agent creation compatible with stock
  runner selection: declared agents are created unbound with explicit legacy
  `opencode_local` selection and a valid provider/model
  (`openai/gpt-5.2-codex`), so stock `POST /agents` neither routes to the
  native `paperclip_runner` OpenCode path with an empty model nor relaxes its
  validation. Existing legacy and pre-bound agents are reused unchanged, and
  host-free regression coverage locks the actual POST body and the rejected
  empty-model failure mode.
- Makes the `restricted_egress` nftables ruleset install idempotent: the
  renderer writes the final plan-owned file only when content changed and
  reports `render_changed=0/1`, so a second `install.yml` run with
  restricted egress enabled reports `changed=0` without staging-file churn.
  Adds host-free regression coverage for unchanged/changed render semantics and
  retains stale temporary-file cleanup for interrupted earlier runs.
- Neutralizes the restricted egress helper layout, status tokens and
  documentation to stable public names (helpers under
  `/usr/local/lib/paperclip-egress/`, config under `/etc/paperclip-egress/`,
  `/etc/sudoers.d/paperclip-egress`, `paperclip-egress-policy.service`, and
  neutral helper filenames) and documents that hosts reused from an earlier
  unreleased candidate must remove those pre-release artifacts before
  running `playbooks/install.yml`.
- Narrows the host-free secret scan so the standard `private_key_jwt`
  protocol term in documentation is not treated as a secret, while still
  flagging an inline JWT-like value assigned to it.
- Replaces the tracked adapter/runtime-image release verification key
  (`release/paperclip-podman-adapter-cosign.pub`) and updates both adapter
  provenance identities in `components.lock.yml` to the new key fingerprint.
- Replaces the tracked helper release verification key
  (`release/keycloak-mcp-helper-cosign.pub`) with the rotated key and updates
  the helper archive checksum, source commit, source archive checksum, and
  provenance identity in `components.lock.yml`.
