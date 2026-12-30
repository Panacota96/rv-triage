# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Entries are generated from
[Conventional Commits](https://www.conventionalcommits.org/) by release-please and reviewed by a human.

## [0.5.1](https://github.com/Panacota96/rv-triage/compare/v0.5.0...v0.5.1) (2026-12-30)


### Bug Fixes

* check a case the same way in every tool ([#35](https://github.com/Panacota96/rv-triage/issues/35)) ([bc21220](https://github.com/Panacota96/rv-triage/commit/bc21220c8f92a14c1c078412f53b008697db8a85))
* **gui:** end the audit log when the window closes during a run ([#46](https://github.com/Panacota96/rv-triage/issues/46)) ([653698f](https://github.com/Panacota96/rv-triage/commit/653698f266969057e29357e52acbcea2fa42d185))
* keep the review log and registered paths on the named folder ([#43](https://github.com/Panacota96/rv-triage/issues/43)) ([47c7177](https://github.com/Panacota96/rv-triage/commit/47c717785ba31335c536b45ad2d3041679ab45a1))

## [0.5.0](https://github.com/Panacota96/rv-triage/compare/v0.4.4...v0.5.0) (2026-12-23)


### Features

* **gui:** in-app How to use help (R-045) ([#30](https://github.com/Panacota96/rv-triage/issues/30)) ([99ba6d5](https://github.com/Panacota96/rv-triage/commit/99ba6d5de48b5efa38d1e5bcc26f7ae421c2222c))


### Bug Fixes

* report dead workers, linked targets and drops during a run ([#33](https://github.com/Panacota96/rv-triage/issues/33)) ([4fdf52f](https://github.com/Panacota96/rv-triage/commit/4fdf52f5176b5f29b4fc763333fb0f8bcda42c6e))

## [0.4.4](https://github.com/Panacota96/rv-triage/compare/v0.4.3...v0.4.4) (2026-12-15)


### Bug Fixes

* **core:** compare log paths case-insensitively on Windows (R-047) ([#29](https://github.com/Panacota96/rv-triage/issues/29)) ([08a31e6](https://github.com/Panacota96/rv-triage/commit/08a31e6e72428880c728262913094fe6f7c6396b))
* **gui:** open links in the browser ([#27](https://github.com/Panacota96/rv-triage/issues/27)) ([16cb187](https://github.com/Panacota96/rv-triage/commit/16cb1875ef408cb9a510ccf0a0251f724fa3461d))

## [0.4.3](https://github.com/Panacota96/rv-triage/compare/v0.4.2...v0.4.3) (2026-12-08)


### Bug Fixes

* **deps:** bump serde_json to 1.0.157 for RUSTSEC-2026-0649/0650 (R-036) ([#25](https://github.com/Panacota96/rv-triage/issues/25)) ([7eff1e1](https://github.com/Panacota96/rv-triage/commit/7eff1e1c4c4088eb704442a07a3ea43f5f4e6471))
* **deps:** bump yanked pin-project-lite 0.2.17 to 0.2.19 (R-034) ([#23](https://github.com/Panacota96/rv-triage/issues/23)) ([5e222d5](https://github.com/Panacota96/rv-triage/commit/5e222d5ca5a0e3ecdb763a4c30c7e9dc6c4c3e4c))

## [0.4.2](https://github.com/Panacota96/rv-triage/compare/v0.4.1...v0.4.2) (2026-11-25)


### Bug Fixes

* **trust:** accept leap seconds only at 23:59:60; test imprint and nonce bounds ([#20](https://github.com/Panacota96/rv-triage/issues/20)) ([4f415d8](https://github.com/Panacota96/rv-triage/commit/4f415d873714d1d8e3ce2ed3ac7c7014c27b824e))
* **trust:** reject malformed timestamp times instead of panicking; require the nonce ([#17](https://github.com/Panacota96/rv-triage/issues/17)) ([31eebe6](https://github.com/Panacota96/rv-triage/commit/31eebe610fe52ea2e6ec203223cb3c604f6e0a9a))

## [0.4.1](https://github.com/Panacota96/rv-triage/compare/v0.4.0...v0.4.1) (2026-11-24)


### Performance Improvements

* **verify:** stream the audit log instead of holding every entry ([#15](https://github.com/Panacota96/rv-triage/issues/15)) ([d25b8d2](https://github.com/Panacota96/rv-triage/commit/d25b8d2fa3c4d5ae656730d3581d67a85b511df6))

## [0.4.0](https://github.com/Panacota96/rv-triage/compare/v0.3.1...v0.4.0) (2026-11-21)


### Features

* **update:** check for a newer release (update-check, start-up banner) ([#13](https://github.com/Panacota96/rv-triage/issues/13)) ([f6955b7](https://github.com/Panacota96/rv-triage/commit/f6955b7178ec52b668c841d7de8c3b6077b5ba64))

## [0.3.1](https://github.com/Panacota96/rv-triage/compare/v0.3.0...v0.3.1) (2026-11-19)


### Bug Fixes

* **deps:** drop the unmaintained chrono dependency (RUSTSEC-2026-0543); every date written or read is golden-tested byte-identical ([b608790](https://github.com/Panacota96/rv-triage/commit/b608790c8d927496f94612e83d51b85d21de65de))

## [0.3.0](https://github.com/Panacota96/rv-triage/compare/v0.2.0...v0.3.0) (2026-11-17)


### Features

* **core:** the package manifest names its collection run ([#9](https://github.com/Panacota96/rv-triage/issues/9)) ([98a11c9](https://github.com/Panacota96/rv-triage/commit/98a11c99e7486bb77e7bc0ed8d8350e9e1fe934a))

## [0.2.0](https://github.com/Panacota96/rv-triage/compare/v0.1.0...v0.2.0) (2026-11-16)


### Features

* RV Triage v0.1 — live Windows collection ([#6](https://github.com/Panacota96/rv-triage/issues/6)) ([edabfee](https://github.com/Panacota96/rv-triage/commit/edabfee9742f62b2ed2ae36876407f26f7c031ea))


### Bug Fixes

* **core:** late audit entries and redirected run folders cannot hide an edited output ([10f26ee](https://github.com/Panacota96/rv-triage/commit/10f26eeedd550907cef42f8bb173f4b1b3a62117))
* **core:** re-hash the outputs a run's audit log records in verify-log and verify-case ([d51d588](https://github.com/Panacota96/rv-triage/commit/d51d5884c84bef3b07197a5901de9471cacb0d6d))
* verify-log and verify-case re-hash the outputs the audit log records ([b0ce351](https://github.com/Panacota96/rv-triage/commit/b0ce351e447ef5b65d5d49c218dade50fd1cfdaf))

## [Unreleased]

### Added
- Project scaffolded with rakvor-tool-forge (rust profile) on 2026-11-11.
