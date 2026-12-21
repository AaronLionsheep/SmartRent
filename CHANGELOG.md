# Changelog

## [1.2.0](https://github.com/AaronLionsheep/SmartRent/compare/v1.1.2...v1.2.0) (2026-12-21)


### Features

* add Lock Event trigger for lock notifications ([#132](https://github.com/AaronLionsheep/SmartRent/issues/132)) ([9d7e268](https://github.com/AaronLionsheep/SmartRent/commit/9d7e2683f6c303c27f783f98dea84862dab48414))
* normalize 2FA secret when saving config ([#131](https://github.com/AaronLionsheep/SmartRent/issues/131)) ([1f8d473](https://github.com/AaronLionsheep/SmartRent/commit/1f8d473fcc79d78f9dddd7ce2dbbec586b32228e))


### Bug Fixes

* close the aiohttp session on shutdown ([#130](https://github.com/AaronLionsheep/SmartRent/issues/130)) ([216c60c](https://github.com/AaronLionsheep/SmartRent/commit/216c60c7c1abd667b99e48113248968b81b179b6))
* don't report unknown leak sensor state as Dry ([#128](https://github.com/AaronLionsheep/SmartRent/issues/128)) ([1e6b316](https://github.com/AaronLionsheep/SmartRent/commit/1e6b3165bcab499c1d6c9aa73071c7e0c35162eb))
* fall back to all devices when the device list filter is empty ([#126](https://github.com/AaronLionsheep/SmartRent/issues/126)) ([c5114dc](https://github.com/AaronLionsheep/SmartRent/commit/c5114dc6780701ca978364b4c55024fb2630da2f))
* round thermostat setpoints before sending to SmartRent ([#127](https://github.com/AaronLionsheep/SmartRent/issues/127)) ([7f6ec2e](https://github.com/AaronLionsheep/SmartRent/commit/7f6ec2e166af0a3fa542b8e685b831f70356d08f))
* support aux_heat mode and log unmapped thermostat values once ([#129](https://github.com/AaronLionsheep/SmartRent/issues/129)) ([578883d](https://github.com/AaronLionsheep/SmartRent/commit/578883d88c36035797e1d7dd6d6f2e5e89e64f58))


### Miscellaneous Chores

* **deps:** refresh pip-compile outputs ([#138](https://github.com/AaronLionsheep/SmartRent/issues/138)) ([6a32f7d](https://github.com/AaronLionsheep/SmartRent/commit/6a32f7d9c09abe4879a53bc012aebcdfae73dc27))
* **deps:** refresh pip-compile outputs ([#139](https://github.com/AaronLionsheep/SmartRent/issues/139)) ([0104d70](https://github.com/AaronLionsheep/SmartRent/commit/0104d706fb2b004399be94504d8d84219c1cb241))
* **deps:** refresh pip-compile outputs ([#144](https://github.com/AaronLionsheep/SmartRent/issues/144)) ([e8302dd](https://github.com/AaronLionsheep/SmartRent/commit/e8302dd4b0359414aee97281b4fc68ab831dee30))
* **deps:** refresh pip-compile outputs ([#145](https://github.com/AaronLionsheep/SmartRent/issues/145)) ([1a58ad9](https://github.com/AaronLionsheep/SmartRent/commit/1a58ad98661cbabce373569aa325e375659d8573))
* **deps:** update dependency pyotp to v2.12.5 ([#135](https://github.com/AaronLionsheep/SmartRent/issues/135)) ([d581243](https://github.com/AaronLionsheep/SmartRent/commit/d581243ff01dc18c884d020fb78c6c923557ece4))
* **deps:** update dependency python to 3.15 ([#113](https://github.com/AaronLionsheep/SmartRent/issues/113)) ([ebcab03](https://github.com/AaronLionsheep/SmartRent/commit/ebcab03769a29888d5b3b9fda394220c6b2b546f))
* **deps:** update dependency ruff to v0.17.7 ([#136](https://github.com/AaronLionsheep/SmartRent/issues/136)) ([db22dc7](https://github.com/AaronLionsheep/SmartRent/commit/db22dc7c2163c6e3423509dd68fa62898b56ab7b))
* **deps:** update dependency ruff to v0.17.8 ([#142](https://github.com/AaronLionsheep/SmartRent/issues/142)) ([7b77a58](https://github.com/AaronLionsheep/SmartRent/commit/7b77a5865c482c1f1192bf7bcab19a6394c46d41))
* **deps:** update googleapis/release-please-action digest to 21a2b05 ([#133](https://github.com/AaronLionsheep/SmartRent/issues/133)) ([5d1331c](https://github.com/AaronLionsheep/SmartRent/commit/5d1331c1574f1f361a6c6f0037d1f9c6f4df3026))
* **deps:** update googleapis/release-please-action digest to 27f1e90 ([#143](https://github.com/AaronLionsheep/SmartRent/issues/143)) ([8ace182](https://github.com/AaronLionsheep/SmartRent/commit/8ace182c742a147153d2c38dcc6918e81ed8ee49))
* **deps:** update googleapis/release-please-action digest to 551209b ([#140](https://github.com/AaronLionsheep/SmartRent/issues/140)) ([abce358](https://github.com/AaronLionsheep/SmartRent/commit/abce3583b13cf589dcfaa12f7bf5edfbf0cf46ce))
* **deps:** update googleapis/release-please-action digest to 668c1de ([#134](https://github.com/AaronLionsheep/SmartRent/issues/134)) ([c3b81da](https://github.com/AaronLionsheep/SmartRent/commit/c3b81da356cea16c863b202e6bc90eda92f8c276))
* **deps:** update marocchino/sticky-pull-request-comment action to v4 ([#137](https://github.com/AaronLionsheep/SmartRent/issues/137)) ([9694c25](https://github.com/AaronLionsheep/SmartRent/commit/9694c25187aa09b24263e45024ce1ab31cc1ab10))
* **deps:** update marocchino/sticky-pull-request-comment action to v4.0.2 ([#141](https://github.com/AaronLionsheep/SmartRent/issues/141)) ([b11287d](https://github.com/AaronLionsheep/SmartRent/commit/b11287d893ae62b7eb52cf204002961b5c12083c))

## [1.1.2](https://github.com/AaronLionsheep/SmartRent/compare/v1.1.1...v1.1.2) (2026-12-06)


### Miscellaneous Chores

* lock requirements with uv and check dependencies only when they change ([#110](https://github.com/AaronLionsheep/SmartRent/issues/110)) ([023191a](https://github.com/AaronLionsheep/SmartRent/commit/023191a802df67dc7e372ef5e47621c2fb447940))

## [1.1.1](https://github.com/AaronLionsheep/SmartRent/compare/v1.1.0...v1.1.1) (2026-12-05)


### Bug Fixes

* log failed SmartRent commands ([#107](https://github.com/AaronLionsheep/SmartRent/issues/107)) ([d37391e](https://github.com/AaronLionsheep/SmartRent/commit/d37391e17a990fee941a1b85fd748ad5f43f13b3))
* only show restart message when credentials change ([#105](https://github.com/AaronLionsheep/SmartRent/issues/105)) ([f045e0e](https://github.com/AaronLionsheep/SmartRent/commit/f045e0ef726d401c5ee9a1f4b58857c1c335b28d))
* remove device update callbacks when devices stop ([#106](https://github.com/AaronLionsheep/SmartRent/issues/106)) ([cb8e13b](https://github.com/AaronLionsheep/SmartRent/commit/cb8e13b1da64711b6dba1eaa45f2b13d608f2949))
* require a SmartRent device when saving a device ([#104](https://github.com/AaronLionsheep/SmartRent/issues/104)) ([61a25b3](https://github.com/AaronLionsheep/SmartRent/commit/61a25b3d810789716bb7d7116a44e03c9428d59a))

## [1.1.0](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.8...v1.1.0) (2026-12-05)


### Features

* add leak sensor device ([#101](https://github.com/AaronLionsheep/SmartRent/issues/101)) ([ee0c946](https://github.com/AaronLionsheep/SmartRent/commit/ee0c946953b7d733281d5c2e00919d8f059ad8b3))
* expose door lock notification and jammed states ([#102](https://github.com/AaronLionsheep/SmartRent/issues/102)) ([bddd91f](https://github.com/AaronLionsheep/SmartRent/commit/bddd91fe6c04ebd22244e6b1cf7363649ea4c92e))

## [1.0.8](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.7...v1.0.8) (2026-12-04)


### Miscellaneous Chores

* **deps:** update dependency pyotp to v2.12.3 ([#97](https://github.com/AaronLionsheep/SmartRent/issues/97)) ([1f9e06f](https://github.com/AaronLionsheep/SmartRent/commit/1f9e06f4b51b5510caffbd4aeb67b4e85593ce8c))
* **deps:** update dependency pyotp to v2.12.4 ([#99](https://github.com/AaronLionsheep/SmartRent/issues/99)) ([133fad4](https://github.com/AaronLionsheep/SmartRent/commit/133fad4e7bf0b9e45adda34199d730a05b679297))

## [1.0.7](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.6...v1.0.7) (2026-11-27)


### Bug Fixes

* keep one device's update error from interrupting live updates ([#80](https://github.com/AaronLionsheep/SmartRent/issues/80)) ([c06288b](https://github.com/AaronLionsheep/SmartRent/commit/c06288b34996e9c77fdc676eee1ea00a08e0ce13))


### Miscellaneous Chores

* **deps:** update amannn/action-semantic-pull-request action to v6.1.2 ([#83](https://github.com/AaronLionsheep/SmartRent/issues/83)) ([72b7270](https://github.com/AaronLionsheep/SmartRent/commit/72b7270c43cdc15e739b6148c8e0079161325206))
* **deps:** update amannn/action-semantic-pull-request action to v6.1.3 ([#91](https://github.com/AaronLionsheep/SmartRent/issues/91)) ([c472535](https://github.com/AaronLionsheep/SmartRent/commit/c472535c4eb403e228900b3e5161314e534a5ec9))
* **deps:** update amannn/action-semantic-pull-request action to v6.1.4 ([#93](https://github.com/AaronLionsheep/SmartRent/issues/93)) ([53b0fc2](https://github.com/AaronLionsheep/SmartRent/commit/53b0fc21bcaa3d0852a5d8dd406eafc4e58bf34a))
* **deps:** update dependency pyotp to v2.11.1 ([#87](https://github.com/AaronLionsheep/SmartRent/issues/87)) ([7aa7a84](https://github.com/AaronLionsheep/SmartRent/commit/7aa7a84fb87215e6b05e39b80e597f99ad06554e))
* **deps:** update dependency pyotp to v2.11.2 ([#88](https://github.com/AaronLionsheep/SmartRent/issues/88)) ([aa54b13](https://github.com/AaronLionsheep/SmartRent/commit/aa54b13888220ae60939b761b2789dbd1ca99652))
* **deps:** update dependency pyotp to v2.12.1 ([#89](https://github.com/AaronLionsheep/SmartRent/issues/89)) ([aa0943e](https://github.com/AaronLionsheep/SmartRent/commit/aa0943ee885022e94e11a11bbbdd1abe605f62d4))
* **deps:** update dependency pyotp to v2.12.2 ([#94](https://github.com/AaronLionsheep/SmartRent/issues/94)) ([3590520](https://github.com/AaronLionsheep/SmartRent/commit/35905205242cf9d8ee58c4491007eb31fb8bab42))
* **deps:** update dependency ruff to v0.17.4 ([#84](https://github.com/AaronLionsheep/SmartRent/issues/84)) ([67955c4](https://github.com/AaronLionsheep/SmartRent/commit/67955c42fc02a02bf413fc072c82480fc3745cf8))
* **deps:** update dependency ruff to v0.17.5 ([#86](https://github.com/AaronLionsheep/SmartRent/issues/86)) ([f9078c5](https://github.com/AaronLionsheep/SmartRent/commit/f9078c5e60f2f5b0818657c3aafbb8265b0bfd47))
* **deps:** update dependency ruff to v0.17.6 ([#90](https://github.com/AaronLionsheep/SmartRent/issues/90)) ([e21b395](https://github.com/AaronLionsheep/SmartRent/commit/e21b395a7a7c1ba443733f4736b66e8f47a6952c))

## [1.0.6](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.5...v1.0.6) (2026-10-29)


### Bug Fixes

* Action handlers don't handle an unlinked SmartRent device ([#78](https://github.com/AaronLionsheep/SmartRent/issues/78)) ([508b754](https://github.com/AaronLionsheep/SmartRent/commit/508b7541b023259cabffc11cb391ac670f556c0c))
* handle unknown thermostat modes during updates ([#76](https://github.com/AaronLionsheep/SmartRent/issues/76)) ([8d8c0cc](https://github.com/AaronLionsheep/SmartRent/commit/8d8c0cc47b500c70828d173d84a0ea332d517033))

## [1.0.5](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.4...v1.0.5) (2026-10-29)


### Bug Fixes

* correct device type in door lock error messages ([c463380](https://github.com/AaronLionsheep/SmartRent/commit/c46338009d696d9db248db7b0913facb400d01ed))
* handle failed SmartRent login during startup ([#61](https://github.com/AaronLionsheep/SmartRent/issues/61)) ([e40bf86](https://github.com/AaronLionsheep/SmartRent/commit/e40bf869491cc5ae61cf553f131614e6d0a36dc7))
* missing credentials crash on plugin startup ([#58](https://github.com/AaronLionsheep/SmartRent/issues/58)) ([16572d5](https://github.com/AaronLionsheep/SmartRent/commit/16572d54426b2359dd4fae9fa2a4a72cea4a7bae))
* respond to lock device actions ([#70](https://github.com/AaronLionsheep/SmartRent/issues/70)) ([2ccea5f](https://github.com/AaronLionsheep/SmartRent/commit/2ccea5f88d8993f0dafd192166bd2eee07d76feb))
* set `IsLockSubType` for lock device ([#63](https://github.com/AaronLionsheep/SmartRent/issues/63)) ([51b345b](https://github.com/AaronLionsheep/SmartRent/commit/51b345b25357f7affe4f51c1ac894e208487ddde))
* undefined variable in startup login error handler ([#64](https://github.com/AaronLionsheep/SmartRent/issues/64)) ([f9c9a13](https://github.com/AaronLionsheep/SmartRent/commit/f9c9a139840f31ff58ca2dc22a9f070ccbfffce5))
* validate 2FA secret before generating codes ([#62](https://github.com/AaronLionsheep/SmartRent/issues/62)) ([538c4a8](https://github.com/AaronLionsheep/SmartRent/commit/538c4a8c10d224fe548c9b322540918e3369e80a))


### Miscellaneous Chores

* **deps:** pin aiohttp to 3.14.4 ([#57](https://github.com/AaronLionsheep/SmartRent/issues/57)) ([7598393](https://github.com/AaronLionsheep/SmartRent/commit/75983932f4826ce106a4b37568dd71903ebeda2a))
* **deps:** update actions/setup-python digest to 6d4fd22 ([f927231](https://github.com/AaronLionsheep/SmartRent/commit/f927231a6fc4c2762d856f4b41c3750ef5d8d3b0))
* **deps:** update actions/setup-python digest to 6d4fd22 ([#45](https://github.com/AaronLionsheep/SmartRent/issues/45)) ([2d4eff4](https://github.com/AaronLionsheep/SmartRent/commit/2d4eff4926caef6638f547f48ee3b14e5d1d7be5))
* **deps:** update dependency aiohttp to v3.14.5 ([#60](https://github.com/AaronLionsheep/SmartRent/issues/60)) ([5aff467](https://github.com/AaronLionsheep/SmartRent/commit/5aff4679f97fb2d093c3c33e37898abe3abc9231))
* **deps:** update dependency more-itertools to v11.2.1 ([42989dd](https://github.com/AaronLionsheep/SmartRent/commit/42989dd795b2632d22d936c26c1d69ff0e2bb494))
* **deps:** update dependency more-itertools to v11.2.1 ([#43](https://github.com/AaronLionsheep/SmartRent/issues/43)) ([647f2ee](https://github.com/AaronLionsheep/SmartRent/commit/647f2eed103a03647ebdc71ecf33c4a1697e09d4))
* **deps:** update dependency ruff to v0.17.3 ([#66](https://github.com/AaronLionsheep/SmartRent/issues/66)) ([735b21a](https://github.com/AaronLionsheep/SmartRent/commit/735b21a2ffa3ad334a441b1443a4a2a72ffc5fdc))
* **deps:** update marocchino/sticky-pull-request-comment action to v3.0.5 ([#69](https://github.com/AaronLionsheep/SmartRent/issues/69)) ([320b5fc](https://github.com/AaronLionsheep/SmartRent/commit/320b5fc6aff4b03bde0d09fce33aebb7140c50c4))


### Docs

* Add documentation ([#47](https://github.com/AaronLionsheep/SmartRent/issues/47)) ([768c8c6](https://github.com/AaronLionsheep/SmartRent/commit/768c8c6054b904aefdf25b8b51fc5562d7a74bf1))
* document login and 2FA errors ([#73](https://github.com/AaronLionsheep/SmartRent/issues/73)) ([06097aa](https://github.com/AaronLionsheep/SmartRent/commit/06097aaea6082142427178c30327f31782757197))
* document Ruff checks ([#74](https://github.com/AaronLionsheep/SmartRent/issues/74)) ([de3b7d6](https://github.com/AaronLionsheep/SmartRent/commit/de3b7d6ccc5f607e781af9a156d7f18c19c58f6f))
* reload plugin to update device list ([#59](https://github.com/AaronLionsheep/SmartRent/issues/59)) ([7551091](https://github.com/AaronLionsheep/SmartRent/commit/755109171cc613f68b5970353f44e51f82aee6a6))
* update door lock actions and dependencies ([#75](https://github.com/AaronLionsheep/SmartRent/issues/75)) ([3b8dfc1](https://github.com/AaronLionsheep/SmartRent/commit/3b8dfc10941f92d33f192083e990db06cd824dd3))

## [1.0.4](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.3...v1.0.4) (2026-07-25)


### Miscellaneous Chores

* **deps:** pin dependencies ([d0d08b0](https://github.com/AaronLionsheep/SmartRent/commit/d0d08b0fec14214895d48faefc1bf639b1d88f28))
* **deps:** pin dependencies ([#40](https://github.com/AaronLionsheep/SmartRent/issues/40)) ([f3cfbd7](https://github.com/AaronLionsheep/SmartRent/commit/f3cfbd775f1c9db7d3fbd6c6143c09265ac86633))
* **deps:** update actions/checkout action to v7 ([4a77e9f](https://github.com/AaronLionsheep/SmartRent/commit/4a77e9f6bc7d41c6fd0878be1683a4bb2a843c07))
* **deps:** update actions/checkout action to v7 ([e156d42](https://github.com/AaronLionsheep/SmartRent/commit/e156d42f0d61f248faf48be77143b5fd104912c5))
* **deps:** update actions/checkout action to v7 ([#37](https://github.com/AaronLionsheep/SmartRent/issues/37)) ([edc9c76](https://github.com/AaronLionsheep/SmartRent/commit/edc9c76e4531c47a5a79a56b97e23d47440f47a8))
* **deps:** update actions/checkout action to v7 ([#41](https://github.com/AaronLionsheep/SmartRent/issues/41)) ([12dcdc7](https://github.com/AaronLionsheep/SmartRent/commit/12dcdc77803dea4516665d6aa4e4e8727e5a44d6))
* **deps:** update actions/setup-python action to v7 ([94f37ed](https://github.com/AaronLionsheep/SmartRent/commit/94f37ed458a40c5b973b712d19510e165813c0f7))
* **deps:** update actions/setup-python action to v7 ([#42](https://github.com/AaronLionsheep/SmartRent/issues/42)) ([dc31bc4](https://github.com/AaronLionsheep/SmartRent/commit/dc31bc4b240cb15eb60a758b3686a29482e84cc8))
* **deps:** update dependency more-itertools to v11.1.0 ([7a5ef70](https://github.com/AaronLionsheep/SmartRent/commit/7a5ef7056598a80d6499e8f9fc7aa55d39a1d6a5))
* **deps:** update dependency more-itertools to v11.1.0 ([#34](https://github.com/AaronLionsheep/SmartRent/issues/34)) ([63a06fe](https://github.com/AaronLionsheep/SmartRent/commit/63a06fe6cead953b75f97ad964c0c10c23775748))
* **deps:** update dependency pyotp to v2.10.0 ([4d23150](https://github.com/AaronLionsheep/SmartRent/commit/4d2315090d528b4fb37ca58b1df82683d4d96f54))
* **deps:** update dependency pyotp to v2.10.0 ([#36](https://github.com/AaronLionsheep/SmartRent/issues/36)) ([82cba4f](https://github.com/AaronLionsheep/SmartRent/commit/82cba4f3623b768c910ab18dad90e255b3b538d7))

## [1.0.3](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.2...v1.0.3) (2026-04-29)


### Miscellaneous Chores

* **deps:** Develop locally with Python 3.13 ([c2cee16](https://github.com/AaronLionsheep/SmartRent/commit/c2cee169c64bdc2c43db559eced542ed1acdf442))
* **deps:** Develop locally with Python 3.13 ([#32](https://github.com/AaronLionsheep/SmartRent/issues/32)) ([813c954](https://github.com/AaronLionsheep/SmartRent/commit/813c9540a66588e685e792bc212ab683beaa40d1))
* **deps:** update dependency more-itertools to v11 ([7c7f11b](https://github.com/AaronLionsheep/SmartRent/commit/7c7f11b01082fe87e3d223aa6bc1b022c69cf370))
* **deps:** update dependency more-itertools to v11 ([#29](https://github.com/AaronLionsheep/SmartRent/issues/29)) ([bcbbac7](https://github.com/AaronLionsheep/SmartRent/commit/bcbbac70cd85184920bbe95e24e9772a2ae7f4ad))
* **deps:** update googleapis/release-please-action action to v5 ([63c8e49](https://github.com/AaronLionsheep/SmartRent/commit/63c8e49146b1202e612b725c8a52260df884546e))
* **deps:** update googleapis/release-please-action action to v5 ([#31](https://github.com/AaronLionsheep/SmartRent/issues/31)) ([7e3f038](https://github.com/AaronLionsheep/SmartRent/commit/7e3f038aa8b23dbcf75748a7614882daaea050fd))
* **deps:** update googleapis/release-please-action digest to 5c625bf ([aed287c](https://github.com/AaronLionsheep/SmartRent/commit/aed287c714f10576b80e3d455878e0ce173ee2dd))
* **deps:** update googleapis/release-please-action digest to 5c625bf ([#30](https://github.com/AaronLionsheep/SmartRent/issues/30)) ([d9fc87f](https://github.com/AaronLionsheep/SmartRent/commit/d9fc87f1b1ac07d048df0e151bb6b53ecdbd6c4d))

## [1.0.2](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.1...v1.0.2) (2026-03-14)


### Miscellaneous Chores

* **deps:** update actions/checkout digest to de0fac2 ([3b95672](https://github.com/AaronLionsheep/SmartRent/commit/3b956727fb52b7fdb367863442f1ab58d042585a))
* **deps:** update actions/checkout digest to de0fac2 ([#22](https://github.com/AaronLionsheep/SmartRent/issues/22)) ([d157e73](https://github.com/AaronLionsheep/SmartRent/commit/d157e735329bb2eb81c2487eb072eeb2ed280347))
* **deps:** update marocchino/sticky-pull-request-comment action to v3 ([f6e7ad4](https://github.com/AaronLionsheep/SmartRent/commit/f6e7ad459561b1fb3500bd41e583f7b3ffd159c3))
* **deps:** update marocchino/sticky-pull-request-comment action to v3 ([#28](https://github.com/AaronLionsheep/SmartRent/issues/28)) ([32cede2](https://github.com/AaronLionsheep/SmartRent/commit/32cede2d8965a8dd65d48da2383105bf209a78f7))

## [1.0.1](https://github.com/AaronLionsheep/SmartRent/compare/v1.0.0...v1.0.1) (2026-01-27)


### Miscellaneous Chores

* Configure Renovate ([#15](https://github.com/AaronLionsheep/SmartRent/issues/15)) ([df52699](https://github.com/AaronLionsheep/SmartRent/commit/df52699eabc5f5d2580cc3c881bd229578f61b9d))
* **deps:** pin dependencies ([ab47d5f](https://github.com/AaronLionsheep/SmartRent/commit/ab47d5fa134241fc2184ee55ceb11f65506613a2))
* **deps:** pin dependencies ([#20](https://github.com/AaronLionsheep/SmartRent/issues/20)) ([995795f](https://github.com/AaronLionsheep/SmartRent/commit/995795fd26d6b35a9e2becd273bf0001d2d3d1ac))
* **deps:** update actions/checkout action to v5 ([37ab24e](https://github.com/AaronLionsheep/SmartRent/commit/37ab24e951159c44097cc85e5de3086b35ddc29e))
* **deps:** update actions/checkout action to v5 ([#19](https://github.com/AaronLionsheep/SmartRent/issues/19)) ([288f9e4](https://github.com/AaronLionsheep/SmartRent/commit/288f9e44535721644d953eaa3e0c6a75ebb93dc6))
* **deps:** update actions/checkout action to v6 ([f9f02f0](https://github.com/AaronLionsheep/SmartRent/commit/f9f02f07c8b8f7114b04a5ec97f73489704cf5fe))
* **deps:** update actions/checkout action to v6 ([#23](https://github.com/AaronLionsheep/SmartRent/issues/23)) ([ed6fc4c](https://github.com/AaronLionsheep/SmartRent/commit/ed6fc4c3a23fd548e6a414642332becaf3780614))
* **deps:** update dependency more-itertools to v10.8.0 ([b526773](https://github.com/AaronLionsheep/SmartRent/commit/b526773c7e947222caab19ec93018821d21d34d3))
* **deps:** update dependency more-itertools to v10.8.0 ([#17](https://github.com/AaronLionsheep/SmartRent/issues/17)) ([32b040f](https://github.com/AaronLionsheep/SmartRent/commit/32b040f7b2cac0773e4f2c57c9ba3bb14a44b276))
* **deps:** update dependency smartrent-py to v0.5.2 ([c3d8680](https://github.com/AaronLionsheep/SmartRent/commit/c3d8680465f3101cf5904330d4a938dfa2d4bb2a))
* **deps:** update googleapis/release-please-action digest to 16a9c90 ([7dc9d35](https://github.com/AaronLionsheep/SmartRent/commit/7dc9d35fd6723633e677f5db82df0ada9cb3b4c8))
* **deps:** update googleapis/release-please-action digest to 16a9c90 ([#21](https://github.com/AaronLionsheep/SmartRent/issues/21)) ([d2b03c2](https://github.com/AaronLionsheep/SmartRent/commit/d2b03c26c5e6dc6466ea92ca82238d59cf5528be))
* release 1.0.1 ([7f0665f](https://github.com/AaronLionsheep/SmartRent/commit/7f0665fb9e8e90865b17a662cbb593445c2b6240))

## 1.0.0 (2025-09-09)


### ⚠ BREAKING CHANGES

* Door Lock and Thermostat support ([#3](https://github.com/AaronLionsheep/SmartRent/issues/3))

### Features

* Door Lock and Thermostat support ([#3](https://github.com/AaronLionsheep/SmartRent/issues/3)) ([64e79b9](https://github.com/AaronLionsheep/SmartRent/commit/64e79b9f46b686082868092afb10bb474a1e8a80))
