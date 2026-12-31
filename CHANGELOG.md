# Changelog

## [0.6.0](https://github.com/compliance-framework/ccf-plugin-harness/compare/v0.5.0...v0.6.0) (2026-12-31)


### Features

* let an error have the vendor's own code ([#32](https://github.com/compliance-framework/ccf-plugin-harness/issues/32)) ([cadfa22](https://github.com/compliance-framework/ccf-plugin-harness/commit/cadfa22381e8736f7732134c6bb453815c7cbb67))
* pin a Smithy model of AWS ([#33](https://github.com/compliance-framework/ccf-plugin-harness/issues/33)) ([e700ead](https://github.com/compliance-framework/ccf-plugin-harness/commit/e700eadbb0de2ec0b5437664ac1b34bc64ec8896))
* serve and judge services of AWS that speak awsJson ([#34](https://github.com/compliance-framework/ccf-plugin-harness/issues/34)) ([1f90f8a](https://github.com/compliance-framework/ccf-plugin-harness/commit/1f90f8ad89ca8788836a58d46b1f2b34b6f7a0d4))


### Bug Fixes

* give the registry of the stack a port that no outgoing connection gets ([#36](https://github.com/compliance-framework/ccf-plugin-harness/issues/36)) ([8d80859](https://github.com/compliance-framework/ccf-plugin-harness/commit/8d80859507d63e56dc9ecf50bf0e35837bfe7612))

## [0.5.0](https://github.com/compliance-framework/ccf-plugin-harness/compare/v0.4.0...v0.5.0) (2026-12-31)


### Features

* accept shared operation ids and fields that a plugin nests ([#28](https://github.com/compliance-framework/ccf-plugin-harness/issues/28)) ([7dd3f81](https://github.com/compliance-framework/ccf-plugin-harness/commit/7dd3f817b85c78b070e22e30b50ab19f0feb2d54))
* correct a single field that a specification has wrong ([#29](https://github.com/compliance-framework/ccf-plugin-harness/issues/29)) ([f142261](https://github.com/compliance-framework/ccf-plugin-harness/commit/f142261cce1e5ae6936fcbf4ab5a91b46f7c4ca5))
* let a policy repo bring what its policies need in the plugin's configuration ([#26](https://github.com/compliance-framework/ccf-plugin-harness/issues/26)) ([abf0bdc](https://github.com/compliance-framework/ccf-plugin-harness/commit/abf0bdc00822602df480e122f5213e325211361f))


### Bug Fixes

* judge a scenario in which every policy skips ([#27](https://github.com/compliance-framework/ccf-plugin-harness/issues/27)) ([6b9bf45](https://github.com/compliance-framework/ccf-plugin-harness/commit/6b9bf459d9a5e9883b7fc20e66a9069748aeb658))
* take the page size 0 for none that was asked for ([#30](https://github.com/compliance-framework/ccf-plugin-harness/issues/30)) ([e83a920](https://github.com/compliance-framework/ccf-plugin-harness/commit/e83a9200b55db2407f36222638bc8a3b3c17da88))

## [0.4.0](https://github.com/compliance-framework/ccf-plugin-harness/compare/v0.3.0...v0.4.0) (2026-12-31)


### Features

* describe an answer that a specification leaves out or has wrong ([#22](https://github.com/compliance-framework/ccf-plugin-harness/issues/22)) ([6ba4de4](https://github.com/compliance-framework/ccf-plugin-harness/commit/6ba4de46aca7a963f75f0f6c9deb6d8c33dbb7cd))
* let a specification of one's own be committed under AGPL-3.0 ([#18](https://github.com/compliance-framework/ccf-plugin-harness/issues/18)) ([37da78e](https://github.com/compliance-framework/ccf-plugin-harness/commit/37da78eff2f799e2eba1755bc2a1b413fb4d3e0f))
* let an operation be called with and without a slash at its end ([#21](https://github.com/compliance-framework/ccf-plugin-harness/issues/21)) ([e783fa7](https://github.com/compliance-framework/ccf-plugin-harness/commit/e783fa739ff68529fbb44c6e3b0d9b8ddc4ffabd))
* let subsets under more licences be committed ([#23](https://github.com/compliance-framework/ccf-plugin-harness/issues/23)) ([d1527ba](https://github.com/compliance-framework/ccf-plugin-harness/commit/d1527ba7144fb9d32b230f7f4245193e2cde3e2f))


### Bug Fixes

* take lists that do not say what is in them ([#19](https://github.com/compliance-framework/ccf-plugin-harness/issues/19)) ([a51b541](https://github.com/compliance-framework/ccf-plugin-harness/commit/a51b541520df899c9b82525cfbe0a453245f80a0))
* tell several files of one address apart ([#20](https://github.com/compliance-framework/ccf-plugin-harness/issues/20)) ([9324ccf](https://github.com/compliance-framework/ccf-plugin-harness/commit/9324ccf2fd56e049583bcad9da9cd96d444c6886))

## [0.3.0](https://github.com/compliance-framework/ccf-plugin-harness/compare/v0.2.0...v0.3.0) (2026-12-31)


### Features

* let e2e/plugin.yaml name the emulator that policy test builds ([#12](https://github.com/compliance-framework/ccf-plugin-harness/issues/12)) ([9e6692b](https://github.com/compliance-framework/ccf-plugin-harness/commit/9e6692bb30c6e701f364387425ad8c2082c3ba6c))
* try the other statuses of a refusal, and want a risk for each violation ([#13](https://github.com/compliance-framework/ccf-plugin-harness/issues/13)) ([d96b510](https://github.com/compliance-framework/ccf-plugin-harness/commit/d96b5104771f3a54d5841870ffc39174935bd33c))


### Bug Fixes

* let pass.yaml expect a skip, for a policy that never passes ([#11](https://github.com/compliance-framework/ccf-plugin-harness/issues/11)) ([63a3fe7](https://github.com/compliance-framework/ccf-plugin-harness/commit/63a3fe713cffc7ae24138c44c3f4e3afe4597545))

## [0.2.0](https://github.com/compliance-framework/ccf-plugin-harness/compare/v0.1.0...v0.2.0) (2026-12-30)


### Features

* test the policies of a repo with one command, and write a new policy's scenarios ([#9](https://github.com/compliance-framework/ccf-plugin-harness/issues/9)) ([212fe3a](https://github.com/compliance-framework/ccf-plugin-harness/commit/212fe3ac12f816d8fa176eae335027828d25766e))


### Bug Fixes

* give lists with stopsEarly whole, and find connections below an interface ([#8](https://github.com/compliance-framework/ccf-plugin-harness/issues/8)) ([46378c1](https://github.com/compliance-framework/ccf-plugin-harness/commit/46378c1fa7031a26d4d2f71ee2d883c8941bc858))

## 0.1.0 (2026-12-30)


### Features

* judge a plugin's calls with the vendor's specification ([#1](https://github.com/compliance-framework/ccf-plugin-harness/issues/1)) ([0b15ea6](https://github.com/compliance-framework/ccf-plugin-harness/commit/0b15ea666adf72f4a4ca5a63d574c1b703ab7e1e))
* judge GraphQL and gRPC, and more ways to sign in ([#3](https://github.com/compliance-framework/ccf-plugin-harness/issues/3)) ([ca23e21](https://github.com/compliance-framework/ccf-plugin-harness/commit/ca23e2165268b944bb201e2e8ce9b0f66f01ab4c))
* run a plugin with its policies on a local stack ([#4](https://github.com/compliance-framework/ccf-plugin-harness/issues/4)) ([482c256](https://github.com/compliance-framework/ccf-plugin-harness/commit/482c256eea476b8c9fc4e3ab850f9adfbbce068e))
* write an emulator with the harness's kit ([#2](https://github.com/compliance-framework/ccf-plugin-harness/issues/2)) ([38884f2](https://github.com/compliance-framework/ccf-plugin-harness/commit/38884f2c3ae47928d40c1308fa4d925e99f81695))


### Bug Fixes

* take the natural path of a wrapped answer, and read a server without a host ([#7](https://github.com/compliance-framework/ccf-plugin-harness/issues/7)) ([0d94135](https://github.com/compliance-framework/ccf-plugin-harness/commit/0d941357aa79db0a354568e176027d2fc9aceb58))
