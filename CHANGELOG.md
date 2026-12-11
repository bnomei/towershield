# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-11

### Performance

- Reduced the time spent checking ordinary requests. In our warm core benchmark,
  the eight-path batch went from 45.1 µs in 0.1.4 to 735 ns in 0.2.0 (about
  61× faster). First-rule hits changed little. See the [per-path results and
  reproduction command](README.md#measured-request-cost).
- Indexed compatible deny rules and shared compiled tables across clones.
  Eligible custom rule sets can skip impossible exact matches by decoded path
  length, and `**` wildcard rules with a fixed ending check that suffix directly.
  The built-in rules, allow priority, and first matching deny remain unchanged.
- Reduced temporary allocations when packing offline Cloudflare exports and
  rendering reports. Exported rules and diagnostics retain their previous meaning.

## [0.1.4] - 2026-12-09

### Documentation

- Documented Laravel for Rust 0.3 setup with global middleware or an outer
  Axum service, and added the `laravel` keyword to the `towershield` crate.

## [0.1.3] - 2026-11-02

### Changed

- Updated Tokio from 1.53.1 to 1.54.1, outside the affected range of
  [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386.html)
  (`AsyncFd` constructor I/O-safety unsoundness). Tokio is a dev dependency;
  TowerShield does not call the affected constructors.
- Updated direct dependency requirements for serde_json (1.0.154), thiserror
  (2.0.21), and http-body-util (0.1.5), and refreshed compatible transitive
  minor/patch versions. Axum's exact matchit 0.8.4 constraint is unchanged.
- Removed unused TOML dependencies and core's runtime serde_json dependency;
  core keeps serde_json only for tests. Its `serde` feature still implements
  serialization traits, while applications supply their chosen serializer.
  Cloudflare retains serde_json for `to_json()` and no longer duplicates it
  as a dev dependency.
- Reduced registry packages in the workspace lockfile from 90 to 80. The
  refreshed lockfile passes `cargo audit --deny warnings`, and `cargo machete`
  reports no unused dependencies as of 2026-11-02.

## [0.1.2] - 2026-11-02

### Added

- 21 evidence-backed built-in rules for credential stores, SMTP secrets,
  directory metadata, PHP per-directory configuration, exposed PHPUnit and
  Laravel Ignition execution paths, and the plural Next.js stack-frame endpoint.
  All additions work without regex; directory-qualified suffix rules also cover
  nested copies without blocking generic configuration filenames.
- Cloudflare export diagnostics for enabled allow rules that are not exported,
  warning that Tower exclusions cannot override an edge block.
- Rule provenance, deployment-specific candidates, and a repeatable advisory
  review process in the security policy, with false-positive fixture coverage.

### Documentation

- Corrected the React Server Components advisory reference to CVE-2025-55182
  and documented why path rules do not address Vite WebSocket file reads.

## [0.1.1] - 2026-08-08

### Added

- A JavaScript ecosystem rule group covering exposed package metadata; npm,
  Yarn, pnpm, and Bun lockfiles; Next.js build and development endpoints; Vite
  development endpoints; and common Next.js, Vite, webpack, and Babel
  configuration files.
- Rules for credential-bearing modern Yarn (`.yarnrc.yml`) and Bun
  (`bunfig.toml`) package-manager configuration.
- A default-on regex expansion tier with 16 broader rules for nested sensitive
  files, JavaScript configs, CMS installations, debug paths, and related probe
  families.
- Feature-gated tests proving the difference between the default regex rule set
  and the dependency-minimal non-regex baseline.
- Package publication metadata and docs.rs all-feature builds for all three
  crates.
- Agent-readiness compatibility coverage that keeps public bot and protocol
  discovery paths reachable, including `robots.txt`, `sitemap.xml`,
  `llms.txt`, Web Bot Auth keys, API catalogs, OAuth/OIDC metadata, OAuth
  Protected Resource metadata, MCP endpoints and server cards, Agent Skills,
  A2A agent cards, and `auth.md`.
- Commerce-protocol discovery coverage for MPP/OpenAPI, UCP, ACP, and common
  checkout endpoints.
- Regression protection distinguishing public discovery from private files:
  `/.well-known/mcp.json` remains reachable, while `/.mcp.json` and secrets
  such as `/.well-known/.env` remain blocked by the applicable default rules.

### Changed

- Enabled regex support by default in `towershield`, `towershield-core`, and
  `towershield-cloudflare`; disabling default features retains the conservative
  exact, prefix, suffix, segment, contains, and wildcard rules.
- Made adapter crates opt out of implicit `towershield-core` defaults and
  forward their own features explicitly, so `--no-default-features` behaves as
  documented throughout the workspace.
- Expanded CI tests to cover the no-default-features configuration.
- Refined crates.io descriptions, keywords, and categories for each package.

### Documentation

- Documented React, Next.js, and Vite coverage, production-path exclusions,
  path-only protection limits, and how to disable regex along with the coverage
  that removes.
- Added an agent-protocol compatibility guide covering bot access control,
  headless MCP and MCP Apps, Agent Skills, A2A, WebMCP, OAuth/OIDC discovery,
  API catalogs, auth.md, x402, MPP, UCP, and ACP.
- Documented which protocols are path-based and which still require
  application-level header, signature, token, browser-permission, or payment
  validation; no blanket `/.well-known/**` allow rule is installed.

### Fixed

- Tightened nested Joomla and Magento regex rules to avoid blocking generic
  application routes containing `administrator`, `installation`, `shell`, or
  `downloader` segments.
- Made the adapter `rayon` features imply their local `regex` features so each
  advertised feature compiles independently.

## [0.1.0] - 2026-08-08

### Added

- `towershield-core`: portable rule model (`Rule`, `RuleSet`, `PathMatcher`,
  `CaseSensitivity`, `RuleGroup`, `RuleDisposition`, and `CompiledRuleSet`).
- `towershield`: Tower `Layer` and `Service` (`ShieldLayer`, `ShieldService`,
  `ShieldBuilder`, and `BlockedResponse`).
- `towershield-cloudflare`: offline Cloudflare Ruleset Engine expression exporter
  (`CloudflareExporter`, `CloudflareExportOptions`, `CloudflarePlan`, and
  `CloudflareCapabilities`).
- 13 built-in rule groups covering secrets, source control, cloud credentials,
  SSH keys, build manifests, framework configuration, WordPress, Joomla,
  Drupal, Magento, PHP web shells, debug endpoints, and AI tool credentials.
- Per-rule case-sensitivity configuration for Tower evaluation and Cloudflare
  export.
- Cloudflare diagnostics that skip wildcard rules whose semantics cannot be
  represented safely by the Rules language.
- Optional Serde, tracing, and regex integrations.
- Rust 2024 edition support with Rust 1.97 as the minimum supported version.
- A uniform TowerShield package and library family: `towershield`,
  `towershield-core`, and `towershield-cloudflare`.
- CI checks for formatting, default/no-default/all-feature builds, tests,
  Clippy, rustdoc, stable-toolchain compatibility, and package metadata.
- Current stable releases for all direct dependencies.
- Data-driven default-rule request fixtures and allocation-aware Divan
  benchmarks for compilation, prepared paths, and mixed request batches.
- An opt-in `towershield-core/rayon` feature for compiling custom sets containing
  at least 256 regex rules in parallel; request evaluation stays sequential.
- Conservative rules for common Composer/RubyGems/gcloud credential stores,
  IDE metadata, framework configs and backup variants, debug consoles, and
  Codex/Claude configuration directories.

### Changed

- Simplified project licensing from `MIT OR Apache-2.0` to MIT-only.
- Built-in compiled rules are cached per process and cloned through shared
  rule tables; custom rule compilation reuses owned matcher strings.
- Request inspection now borrows ordinary paths and lazily allocates only for
  percent-decoding or uppercase case folding. Allow and deny rules are stored
  separately to avoid a redundant pass through deny-only rule sets.

### Documentation

- Added an Axum quickstart, crate and feature reference, custom-rule examples,
  Cloudflare export guide, threat model, path-inspection policy, and release
  maintenance guidance.

## Built-in rule versioning policy

Adding a new built-in rule may cause a previously-allowed path to be blocked.
This is a **behavioural change**. Before 1.0, the built-in set is still being
established and these changes may ship in patch releases; applications should
review the changelog before upgrading. After 1.0, changes are treated as
follows:

- **Adding a built-in rule**: minor version bump.
- **Removing or weakening a built-in rule**: major version bump.
- **Correcting a rule that was incorrectly blocking a non-scanner path**:
  treated as a bug fix (patch version).

Applications that are concerned about unexpected blocking from new rules
should pin an exact version and review rule changes before upgrading.

[Unreleased]: https://github.com/bnomei/towershield/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/bnomei/towershield/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/bnomei/towershield/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/bnomei/towershield/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/bnomei/towershield/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/bnomei/towershield/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bnomei/towershield/releases/tag/v0.1.0
