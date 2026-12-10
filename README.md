# AcmeX

[![Crates.io](https://img.shields.io/crates/v/acmex.svg)](https://crates.io/crates/acmex)
[![Documentation](https://docs.rs/acmex/badge.svg)](https://docs.rs/acmex)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE-APACHE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)

**AcmeX** is a modular, enterprise-grade ACME v2 (RFC 8555) client and server ecosystem written in Rust. It is designed
for high performance, reliability, and extensibility, supporting various DNS providers, storage backends, and
cryptographic libraries. AcmeX enables automated certificate lifecycle management with advanced features like OCSP
verification, multi-provider DNS-01 challenges, and a RESTful management API.

## 🏗 Architecture

AcmeX follows a layered design to ensure separation of concerns and ease of maintenance:

- **Application Layer**: CLI and REST API (Axum-based) entry points for user interaction.
- **Orchestration Layer**: High-level workflow management for provisioning, validation, and renewal processes.
- **Scheduling Layer**: Task execution and concurrency management for asynchronous operations.
- **Protocol Layer**: Low-level ACME implementation (JWS, Nonce management, Directory handling).
- **Storage Tier**: Pluggable backends (File, Redis, Memory, Encrypted) for persistence.
- **Certificate Tier**: Chain verification, CSR generation, and OCSP status checking for security.

## 🚀 Key Features

- **Full ACME v2 Support**: Complete implementation of RFC 8555, including all challenge types and account management.
- **Asynchronous Execution**: Non-blocking task polling for long-running operations, ensuring responsiveness.
- **Multiple Challenge Types**: Support for `HTTP-01`, `DNS-01`, and `TLS-ALPN-01` challenges.
- **Extensive DNS Support**: Built-in providers for Cloudflare, AWS Route53, Alibaba Cloud, Azure, Google Cloud, Huawei,
  Tencent, and more.
- **Flexible Storage**: Support for local files, Redis, and encrypted storage backends.
- **Multi-CA Support**: Integration with Let's Encrypt, Google CA, ZeroSSL, and custom ACME servers.
- **Observability**: Integrated metrics (Prometheus), structured logging (Tracing), and OpenTelemetry support.
- **Security First**: Memory safety via Rust, `zeroize` for sensitive data, and RFC 7807 error reporting.
- **CLI and API**: Command-line interface and RESTful API for easy integration and management.
- **Feature Gates**: Optional dependencies for DNS providers, storage backends, and crypto libraries to keep the core
  lightweight.

## 🛠 Installation

Add AcmeX to your `Cargo.toml`:

```toml
[dependencies]
acmex = "0.8.0"
```

### Feature Flags

Enable optional features as needed:

```toml
[dependencies.acmex]
version = "0.8.0"
features = ["dns-cloudflare", "redis"]
```

Available features:

- **Crypto**: `aws-lc-rs` (enabled by default)
- **TLS**: Rustls with AWS-LC as the bundled provider
- **Storage**: `redis`
- **DNS Providers**: `dns-cloudflare`, `dns-route53`, `dns-alibaba`, `dns-azure`, `dns-google`, `dns-huawei`,
  `dns-tencent`, etc.
- **CAs**: `google-ca`, `zerossl-ca`

## 📖 Quick Start

### Basic Certificate Issuance

```rust
use acmex::prelude::*;

#[tokio::main]
async fn main() -> Result<()> {
    // 1. Configure the client
    let config = AcmeConfig::lets_encrypt_staging()
        .with_contact(Contact::email("admin@example.com"))
        .with_tos_agreed(true);

    let mut client = AcmeClient::new(config)?;

    // 2. Set up challenge solvers
    let mut solver_registry = ChallengeSolverRegistry::new();
    // For DNS-01 challenge with Cloudflare (enable dns-cloudflare feature)
    // solver_registry.register(Box::new(CloudflareSolver::new(api_token, zone_id)?));
    // For HTTP-01 challenge
    // solver_registry.register(Box::new(Http01Solver::new()));

    // 3. Issue a certificate
    let domains = vec!["example.com".to_string(), "www.example.com".to_string()];
    let bundle = client.issue_certificate(domains, &mut solver_registry).await?;

    // 4. Save the certificate
    bundle.save_to_files("cert.pem", "key.pem")?;

    Ok(())
}
```

> **Note (v0.9.0)**: `issue_certificate(Vec<String>, _)` and `NewOrderRequest::new(Vec<String>)`
> are DNS-only compatibility entries — every string is treated as a DNS name (validated and
> normalized). For wildcard and IP (RFC 8738) identifiers use the strong-typed entries:
> `Identifier::try_dns("*.example.com")`, `Identifier::try_ip("2001:db8::1")` with
> `client.issue_identifiers(...)` / `NewOrderRequest::from_identifiers(...)`. See
> `docs/roadmap/v0.9.0/T01_MIGRATION_NOTES.md` for the full migration record.

### The `acmex` CLI

The binary wraps the same durable pipeline as the library (no duplicated
logic — every command goes through the Application Service and the
workflow engine):

```bash
# Scaffold a project: validated acmex.toml + storage directories.
# Refuses to overwrite an existing configuration.
acmex init --dir . --ca letsencrypt --env staging --challenge dns-01 --email ops@example.com

# Request a certificate. Default mode submits the operation and exits
# (a worker executes it); --wait drives the engine in-process.
acmex obtain --domains example.com --email ops@example.com --challenge dns-01 --wait

# Renewal daemon: workflow worker + ARI-first renewal scanning, no HTTP API.
# Ctrl+C / SIGTERM stops both loops.
acmex daemon --config acmex.toml --check-interval 3600

# REST API + embedded workflow worker + metrics endpoint.
acmex serve --config acmex.toml --addr 127.0.0.1:8080

# Reference remote delivery agent: serves the server side of the
# HttpAgentSink deployment protocol on its own host. Token comes from a
# SecretRef (`env:VAR` or `file:/path`); bare strings are rejected.
acmex agent serve --listen 127.0.0.1:9460 --token-ref env:AGENT_TOKEN
```

Repository durability is configurable in `acmex.toml`:

```toml
[repository.file]
path = ".acmex/repository"
fsync = "always"        # default: crash-safe per write
# fsync = "interval"    # opt-in group commit (like Redis AOF everysec)
# fsync_interval_ms = 100
```

Account-key secrets under `.acmex/secrets` are always fsynced immediately,
regardless of the mode.

Optional OpenTelemetry tracing: set `OTEL_EXPORTER_OTLP_ENDPOINT` before
starting any command; exporter failures degrade to plain logs.

### Running the API Server

```bash
# Build and run the server
cargo run -- --config acmex.toml
```

Example `acmex.toml`:

```toml
[server]
host = "0.0.0.0"
port = 8080
api_key = "your-secret-api-key"

[storage]
backend = "file"
path = "./data"

[acme]
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
contact_email = "admin@example.com"
```

### 🔀 HTTP Proxy Support

If your server cannot reach the CA (ZeroSSL, Let's Encrypt, …) directly,
route all ACME traffic through an HTTP or SOCKS5 proxy:

```toml
[acme.proxy]
url = "http://proxy.internal:3128"        # or socks5://proxy.internal:1080
# no_proxy = "localhost,.internal,10.0.0.0/8"
# username = "proxy-user"
# password = "env:PROXY_PASSWORD"         # SecretRef; credentials never logged
```

Pure-environment deployments can skip the config file entirely with
`ACMEX_ACME_PROXY_URL` (and `ACMEX_ACME_NO_PROXY`). Note that configuring
the section replaces reqwest's ambient `https_proxy` detection for the
ACME client rather than stacking on it. See
[docs/PROXY_SUPPORT_ZH.md](docs/PROXY_SUPPORT_ZH.md) for full semantics.

## 🛠 Development

### Prerequisites

- Current stable Rust. CI also checks the nightly toolchain.
- Docker (for Redis testing)

### Building

```bash
cargo build
```

### Running Tests

```bash
cargo test
```

### Examples

Explore the `examples/` directory for more usage patterns:

- [Intent-Based Issuance](examples/intent_issuance.rs) — v0.9+ durable workflow: `CertificateIntent` → application service → in-process workflow engine → deployed certificate (runs offline)
- [Renewal Controller](examples/renewal_controller.rs) — ARI-first renewal decisions, jitter and shadow mode (runs offline)
- [Basic Issuance](examples/basic_issuance.rs) — legacy `AcmeClient` style
- [DNS-01 Challenge](examples/dns_01_challenge.rs) — legacy style; requires `--features dns-cloudflare`
- [API Server Custom](examples/api_server_custom.rs) — legacy style embedded REST API

## 📄 Documentation

Detailed documentation is available in the `docs` directory:

- [Architecture Overview](docs/ARCHITECTURE.md)
- [DNS Providers Guide](docs/DNS_PROVIDERS.md)
- [API Implementation](docs/api/README.md)
- [Observability Guide](docs/OBSERVABILITY.md)
- [V0.8.0 Release Notes](docs/RELEASE_NOTES_v0.8.0.md)

API documentation: [docs.rs/acmex](https://docs.rs/acmex)

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details on how to get started.

### Reporting Issues

- [GitHub Issues](https://github.com/houseme/acmex/issues)
- For security issues, please email [housemecn@gmail.com](mailto:housemecn@gmail.com)

## 📜 License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
