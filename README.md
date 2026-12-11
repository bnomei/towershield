# TowerShield

[![Crates.io Version](https://img.shields.io/crates/v/towershield)](https://crates.io/crates/towershield)
[![Docs.rs](https://img.shields.io/docsrs/towershield)](https://docs.rs/towershield)
[![CI](https://img.shields.io/github/actions/workflow/status/bnomei/towershield/ci.yml?branch=main)](https://github.com/bnomei/towershield/actions/workflows/ci.yml)
[![Crates.io Downloads](https://img.shields.io/crates/d/towershield)](https://crates.io/crates/towershield)
[![License](https://img.shields.io/crates/l/towershield)](https://crates.io/crates/towershield)
[![Axum / Laravel Rust](https://img.shields.io/badge/Axum_%2F_Laravel_Rust-555)](#installation)
[![Discord](https://flat.badgen.net/badge/discord/bnomei?color=7289da&icon=discord&label)](https://discordapp.com/users/bnomei)
[![Buymecoffee](https://flat.badgen.net/badge/icon/donate?icon=buymeacoffee&color=FF813F&label)](https://www.buymeacoffee.com/bnomei)

TowerShield blocks scanner requests for paths like `/.env` and `/.git/config`
before they reach your [Axum](#quick-start-with-axum) or [Laravel for Rust](#laravel-for-rust) handlers. It includes a
framework-neutral rule engine, a Tower middleware layer, and an offline
Cloudflare Ruleset Engine exporter.

**TowerShield 0.2.0 is 61× faster than 0.1.4** in our [eight-path benchmark](#measured-request-cost):
the core checked four allowed paths and four blocked paths in **735 nanoseconds total**.
Checking a single allowed API path (`/api/v1/users/42`) took **58 nanoseconds**.
These timings cover the path check with built-in rules already compiled, before routing or handler work.

This project is a path denylist, not a general-purpose web application
firewall (WAF). Use it as one inexpensive layer in a defence-in-depth setup.

## Workspace crates

| Crate | Purpose | API documentation |
| --- | --- | --- |
| [`towershield`](crates/shield-tower) | Tower `Layer` and `Service` for rejecting matched requests. | [docs.rs](https://docs.rs/towershield) |
| [`towershield-core`](crates/shield-core) | Portable rules, matchers, serialization, and built-in rules. | [docs.rs](https://docs.rs/towershield-core) |
| [`towershield-cloudflare`](crates/shield-cloudflare) | Offline Cloudflare expression and Rulesets API JSON generation. | [docs.rs](https://docs.rs/towershield-cloudflare) |

## Requirements

- Rust 1.97 or newer (the project's current stable toolchain).
- A Tower-compatible HTTP service. Axum is supported through its Tower
  integration.

The library performs no network calls and needs no runtime credentials.

## Installation

Add the Tower middleware to your application:

```toml
[dependencies]
towershield = "0.2"
```

Add `towershield-core` when you want to construct or serialize rules directly,
and add `towershield-cloudflare` when you want offline Cloudflare output. The
package and Rust library names follow the same `towershield*` family:

```toml
[dependencies]
towershield-core = "0.2"
towershield-cloudflare = "0.2"
```

## Quick start with Axum

Build the complete router, then wrap it with `Layer::layer`:

```rust
use axum::{routing::get, Router};
use towershield::ShieldLayer;
use tower::Layer;

fn main() {
    let router: Router = Router::new()
        .route("/", get(|| async { "Hello, world!" }))
        .route("/api/users", get(|| async { "[]" }));

    let _app = ShieldLayer::default().layer(router);
}
```

The resulting service returns `404 Not Found` for a built-in probe such as
`/.env` and forwards `/api/users` unchanged.

Wrapping the complete router inspects the request before Axum chooses a route
or fallback. `router.layer(ShieldLayer::default())` runs after that choice.
The working example verifies both blocked and allowed requests:

```bash
cargo run --example axum --package towershield
```

Expected output ends with:

```text
All assertions passed.
```

## Laravel for Rust

In the [Laravel for Rust starter](https://github.com/laravel/rust), run `cargo add towershield@0.2`,
then add this line inside the existing `with_middleware` closure in `src/app.rs`:

```rust
middleware.prepend(laravel::http::layer(towershield::ShieldLayer::default()));
```

Keep `laravel serve` and your existing routes. `GET /.env` returns an empty `404`;
`GET /api/version` still returns the starter's version response.

This uses Laravel's [Tower layer adapter](https://laravel.com/rust/docs/middleware#tower-layers).
Prepending **globally** checks paths before Laravel dispatches to web routes,
API routes, static files in `public/`, or the fallback. A block skips the
remaining middleware, including session startup. The HTTP kernel still runs:
for example, Laravel assigns a request ID and handles `/up` before global
middleware. Files served directly by a CDN or reverse proxy never reach this layer.

To distinguish a block from an ordinary missing route, use the
[block callback](#observe-blocked-requests). If you proxy Vite through this
server in development, its `/@vite/client` path is denied by default.

<details>
<summary>Reject requests before Laravel's HTTP kernel (custom Axum server)</summary>

Use this **instead of** registering global middleware if you own the listener
and want blocked requests to skip Laravel entirely. In the starter, also run
`cargo add tower@0.5`. Save this as `examples/shielded.rs` and run
`cargo run --example shielded` with your usual application configuration:

```rust
use std::net::SocketAddr;

use laravel::axum::{self, ServiceExt, body::Body};
use tower::Layer;
use towershield::ShieldLayer;

#[tokio::main]
async fn main() -> laravel::Result<()> {
    let app = app::create();
    let _logs = app.init_logging()?;
    app.boot().await?;

    let router = app.into_router().into_service::<Body>();
    let service = ShieldLayer::default().layer(router);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8000").await?;
    axum::serve(listener, service.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
```

Wrapping the booted application's [complete router](https://docs.rs/laravel-rust/0.3.0/laravel/foundation/struct.Application.html#method.into_router)
keeps even unmatched probes out of Laravel. Allowed requests retain the peer
address Laravel uses for trusted proxies. This server does not run Laravel's
connection limit, idle timeout, server ticks, or shutdown sequence. Prefer the
global middleware recipe to keep `laravel serve` and its server lifecycle.

</details>

Tested with `laravel-rust` 0.3.0 (Rust 1.99 or newer) and `towershield` 0.1.3.

## Configure rules

`ShieldLayer::default()` uses the built-in rule set. Add a high-confidence
application-specific deny rule with the builder:

```rust
use towershield::{PathMatcher, Rule, RuleGroup, ShieldLayer};

let layer = ShieldLayer::builder()
    .add_rule(Rule::deny(
        "custom.internal_debug",
        RuleGroup::Custom("myapp".into()),
        "Block the internal debug probe",
        PathMatcher::Exact("/internal/debug".into()),
    ))
    .build();
```

Rules are ASCII case-insensitive by default. Opt into case-sensitive matching
for a custom rule when your router distinguishes path case:

```rust
use towershield::{CaseSensitivity, PathMatcher, Rule, RuleGroup};

let rule = Rule::deny(
    "custom.admin",
    RuleGroup::Custom("myapp".into()),
    "Block the case-sensitive admin path",
    PathMatcher::Exact("/Admin".into()),
)
.with_case_sensitivity(CaseSensitivity::Sensitive);
```

### Add an exclusion

Allow rules take precedence over all deny rules. Use a narrow matcher for a
legitimate path that would otherwise be blocked:

```rust
use towershield::{PathMatcher, Rule, RuleGroup, ShieldLayer, DEFAULT_RULES};

let rules = DEFAULT_RULES.get().push(Rule::allow(
    "app.legitimate_path",
    RuleGroup::Custom("application".into()),
    "Allow the application's legitimate endpoint",
    PathMatcher::Exact("/internal/debug".into()),
));

let layer = ShieldLayer::builder().with_ruleset(rules).build();
```

### Change the blocked response

Blocked responses contain an empty body and `content-length: 0`. The default
status is `404 Not Found`; change it when your application requires another
status:

```rust
use http::StatusCode;
use towershield::{BlockedResponse, ShieldLayer};

let layer = ShieldLayer::builder()
    .with_blocked_response(BlockedResponse::with_status(StatusCode::FORBIDDEN))
    .build();
```

### Observe blocked requests

Register a callback, or use the default `tracing` feature for structured debug
events:

```rust
use towershield::ShieldLayer;

let layer = ShieldLayer::builder()
    .on_block(|matched, method, path| {
        println!("blocked {method} {path} by {}", matched.rule_id);
    })
    .build();
```

The callback receives the decoded URI path, without its query string. Do not
log secrets discovered in paths or add sensitive headers, cookies, or request
bodies to this event.

## Export rules for Cloudflare

`towershield-cloudflare` converts the same deny rules into expressions and a
Rulesets API-compatible JSON payload. It does not deploy the payload or access
Cloudflare credentials.

```rust
use towershield_cloudflare::{
    CloudflareExportOptions, CloudflareExporter, CloudflarePlan,
};
use towershield_core::DEFAULT_RULES;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let options = CloudflareExportOptions::builder()
        .hostnames(["example.com", "www.example.com"])
        .plan(CloudflarePlan::Pro)
        .build();

    let output = CloudflareExporter::export(&DEFAULT_RULES.get(), &options)?;
    println!("{}", output.report.to_string_report());
    println!("{}", output.to_json()?);
    Ok(())
}
```

Review `output.report.diagnostics` before deployment. Cloudflare and Tower do
not normalize every path in exactly the same way; see the
[`towershield_cloudflare::parity`](https://docs.rs/towershield-cloudflare/latest/towershield_cloudflare/parity/)
module for the compatibility boundaries.

Enabled allow rules produce export warnings: they are **not** Cloudflare
exclusions. Remove conflicting deny rules from the exported set or configure
equivalent edge exclusions before deploying it; a Tower allow cannot undo an
edge block.

## Built-in rule groups

The default rules cover 14 categories of high-confidence scanner probes:

| Group | Example paths |
| --- | --- |
| Secrets and environment files | `/.env`, `/.npmrc`, `/.netrc` |
| Source-control metadata | `/.git/`, `/.svn/`, `/.hg/` |
| Cloud credentials | `/.aws/credentials`, `/gcp-credentials.json` |
| SSH keys and certificates | `/.ssh/`, `/id_rsa`, `*.pem`, `*.key` |
| Build and deployment manifests | `/Dockerfile`, `/terraform.tfstate` |
| Framework configuration | `/config/master.key`, `/settings.py`, `/appsettings.json` |
| JavaScript, React, and Next.js tooling | `/package.json`, `/bun.lock`, `/.next/`, `/__nextjs_original-stack-frame`, `/@vite/client` |
| WordPress | `/wp-login.php`, `/wp-admin/`, `/xmlrpc.php` |
| Joomla | `/administrator/`, `/installation/` |
| Drupal | `/sites/default/`, `/update.php` |
| Magento | `/downloader/`, `/shell/` |
| PHP web shells | `/c99.php`, `/r57.php`, `/shell.php` |
| Debug and actuator endpoints | `/debug/pprof/`, `/actuator`, `/server-status` |
| AI and developer-tool credentials | `/.codex/`, `/.cursor/`, `/.claude.json` |

Applications serving WordPress, Joomla, Drupal, Magento, PHP, build manifests,
developer-tool files, or deliberately exposed Next.js/Vite development
endpoints should review the built-ins and add precise allow rules before
enabling the middleware. Normal production assets such as `/_next/static`,
`/_next/image`, JavaScript bundles, and `/manifest.json` remain allowed.

Additional credential-file rules cover Cargo, uv, Poetry, GitHub CLI, GitLab
Runner, Terraform CLI, Kubernetes, Google application default credentials,
Gemini CLI, and Windsurf. These use slash-bounded, directory-qualified suffixes
(or distinctive secret filenames), so copied home directories are covered even
without regex. They do not block every `config.toml`, `settings.json`, or AI
documentation file. PHPUnit `eval-stdin.php`, Laravel's
`/_ignition/execute-solution`, Next.js's plural
`/__nextjs_original-stack-frames`, `.user.ini`, `.DS_Store`, and SMTP key/token
files are also denied. See [rule evidence and review policy](SECURITY.md#rule-evidence-and-review)
for sources and scope.

## Agent-ready protocol compatibility

TowerShield keeps legitimate public discovery and protocol paths reachable,
including `robots.txt`, OAuth/OIDC metadata, MCP server cards and endpoints,
Agent Skills, A2A cards, API catalogs, and UCP/ACP commerce discovery. It also
distinguishes public discovery from private configuration: for example,
`/.well-known/mcp.json` remains allowed while `/.mcp.json` is blocked.

These protocols are not all path-based. Web Bot Auth uses HTTP signatures;
WebMCP is a browser API; x402 and MPP use HTTP `402`, headers, and payment
payloads; and OAuth requires token and issuer validation. TowerShield does not
claim to implement those layers. See the
[agent protocol compatibility guide](AGENT_PROTOCOLS.md) for canonical paths,
standards maturity, MCP Apps versus headless MCP, security boundaries, and the
full compatibility matrix.

## Path inspection policy

For every request, the Tower service derives an inspection path:

1. Read `http::Uri::path()`; query strings are excluded.
2. Percent-decode the path exactly once.
3. Preserve invalid percent sequences verbatim.
4. Lazily produce an ASCII-lowercase form only when a rule needs it.
5. Evaluate allow rules, then deny rules.

The middleware does not collapse `.` or `..`, normalize duplicate slashes,
convert backslashes, or mutate the original request. See
[`inspection.rs`](crates/shield-core/src/inspection.rs) for the exact policy.

## Threat model and boundaries

The built-in rules target automated probes for well-known sensitive paths and
cover trivial one-pass percent-encoding variants such as `%2eenv`.

This project does not provide:

- SQL injection, XSS, RCE, or OWASP Core Rule Set detection.
- Header, query-string, request-body, or response-body inspection.
- IP reputation, rate limiting, DDoS mitigation, or CAPTCHA.
- Authentication, authorization, TLS termination, or redirect management.
- Runtime rule downloads, background workers, or network calls.
- Protection from novel obfuscation, targeted reconnaissance, or
  vulnerabilities in allowed application routes.

The JavaScript rules reduce exposed-file and development-endpoint probing;
they are not substitutes for framework updates. In particular, path-only
filtering cannot mitigate Next.js middleware-header bypasses such as
[CVE-2025-29927](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw)
or attacker-controlled React Server Components protocol payloads such as
[CVE-2025-55182](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components).
Likewise, Vite's [WebSocket `fetchModule` file-read vulnerability](https://github.com/vitejs/vite/security/advisories/GHSA-p9ff-h696-f583)
requires patching and restricting development-server access; denying `/@fs/`
does not inspect WebSocket messages.

## Cargo features

Features are defined per crate:

| Crate | Feature | Default | Purpose |
| --- | --- | --- | --- |
| `towershield-core` | `serde` | Yes | Implement Serde traits for rules; applications choose their JSON, TOML, or other serializer. |
| `towershield-core` | `regex` | Yes | Enable regex matchers and 16 broader built-in rules. |
| `towershield-core` | `rayon` | No | Enable regex support and parallelize compilation of large regex-heavy custom rule sets. |
| `towershield` | `tracing` | Yes | Emit structured debug events for blocked requests. |
| `towershield` | `regex` | Yes | Enable regex matchers and the broader built-in rule tier. |
| `towershield` | `rayon` | No | Forward the core crate's opt-in parallel compilation. |
| `towershield-cloudflare` | `serde` | Yes | Serialize Rulesets API output as JSON. |
| `towershield-cloudflare` | `regex` | Yes | Export regex matchers and include the broader built-in rule tier. |
| `towershield-cloudflare` | `rayon` | No | Forward the core crate's opt-in parallel compilation. |

The core `serde` feature does not depend on `serde_json` or `toml`. Add the
serializer your application uses directly. The Cloudflare crate retains
`serde_json` for its `to_json()` API.

### Disabling regex

Regex support is on by default because it materially improves the built-in
coverage. To remove the regex dependency from the Tower middleware:

```toml
towershield = { version = "0.2", default-features = false, features = ["tracing"] }
```

For `towershield-core` or `towershield-cloudflare`, re-enable `serde` explicitly
if you still need serialization:

```toml
towershield-core = { version = "0.2", default-features = false, features = ["serde"] }
towershield-cloudflare = { version = "0.2", default-features = false, features = ["serde"] }
```

This does **not** disable TowerShield. The conservative exact, prefix, suffix,
segment, contains, and wildcard baseline remains. It does remove 16 expansion
rules, so nested environment and credential files, nested package manifests and
framework configs, nested CMS installations, PHP shell filenames, debug paths,
and AI-tool metadata receive substantially less coverage. For example,
`/package-lock.json` remains blocked while `/frontend/package-lock.json` is no
longer caught by the built-in set.

Cargo features are additive, so another dependency can re-enable regex. Check
the resolved graph with:

```console
cargo tree -e features -i towershield-core
```

The Cloudflare exporter emits diagnostics and skips regex rules when the
selected Cloudflare plan does not support the `matches` operator.

## Performance model

The built-in rules compile once per process and are shared by default layers.
Custom rule sets compile when their layer is built. Ordinary lowercase,
unencoded paths borrow the URI path and allocate nothing during inspection;
percent-decoding and ASCII case folding allocate lazily only when required.
Allow rules are checked first. The built-in denylist checks its first rule
directly, then uses an index to find the earliest matching rule. Eligible
custom denylists can index an initial run of compatible rules with the same
case policy. For example, appending a substring rule to the defaults keeps
the defaults indexed. On an index miss, evaluation checks the remaining denies
in declaration order. If every remaining rule matches an exact path, a large
remainder can be skipped when none of its paths has the request's decoded byte
length. Index size limits never limit rule coverage. Without an index the
shield scans the denies in order. A blocked decision owns its match metadata
and returns before invoking the inner service.

The optional `rayon` feature is intentionally narrow: it activates only when
an enabled custom set contains at least 256 regex rules. Exact, prefix, suffix,
and ordinary-sized sets remain sequential, and request evaluation is never
parallelized. This keeps Rayon scheduling and memory overhead away from the
latency-sensitive request path.

### Measured request cost

We ran the [same core benchmark](crates/shield-core/benches/core_checker.rs)
on 0.1.4 and 0.2.0 with the default features. Each iteration starts with a raw
path, builds its inspection form, and evaluates the compiled built-in rules.

| Warm core workload | 0.1.4 | 0.2.0 |
| --- | ---: | ---: |
| Allow `/api/v1/users/42` | 17.4 µs | 58 ns |
| Block `/.env` on the first rule | 34 ns | 36 ns |
| Decode `/%2eenv` and block it | 53 ns | 59 ns |
| Block `/.codex/auth.json` on a later rule | 978 ns | 298 ns |
| Eight paths, four allowed and four blocked (whole batch) | 45.1 µs | 735 ns |

The biggest gain is on paths that used to scan many rules. The first-rule block
was already cheap. Building the indexes costs extra at startup; construct the
layer once and reuse it. These numbers exclude compilation, HTTP, the network,
and your handler. CPU, build profile, Cargo feature unification, and traffic mix
can all change the result.

We used one pinned CPU in a Linux x86-64 orb (2.60 GHz Intel Xeon, Rust 1.97.1).
The table reports the median of six run medians per version, alternating which
version ran first. To measure the same cases on your hardware, run this in each
checkout:

```bash
cargo bench --locked -p towershield-core --bench core_checker -- \
  inspect_and_evaluate mixed_request_batch --sample-count 100 --sample-size 256
```

## Project maintenance

- [Changelog](CHANGELOG.md)
- [Contributing guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Agent protocol compatibility](AGENT_PROTOCOLS.md)
- [Axum example](crates/shield-tower/examples/axum.rs)

## License

Licensed under the [MIT License](LICENSE).
