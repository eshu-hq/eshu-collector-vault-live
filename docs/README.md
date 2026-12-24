# Documentation

These docs explain the Vault live collector: what it collects, how to
configure and run it, and how to operate or troubleshoot it. New here?
Start with [Getting started](getting-started/README.md), then check
[Architecture](architecture/README.md) for the trust boundary and claim flow.

| Section | What you'll find there |
|---|---|
| [Getting started](getting-started/README.md) | Run it once, see facts come back |
| [Configuration](reference/configuration.md) | Every config field, credentials, claim budget, and [config.example.yaml](../config.example.yaml) |
| [Facts](reference/facts.md) | The nine fact kinds it emits, mirroring [manifest.yaml](../manifest.yaml) |
| [Architecture](architecture/README.md) | Vocabulary, where it sits, claim flow, and trust boundary |
| [Diagrams](diagrams/README.md) | Every diagram in one place, with text versions |
| [Seed and install](guides/seed-and-install.md) | Install the binary and stamp the digest-pinned manifest |
| [Operate](guides/operate.md) | Stderr diagnostics, exit codes, and pinned dependencies |
| [Troubleshoot](guides/troubleshoot.md) | Common failure classes, coverage warnings, and fixes |
| [Release](guides/release.md) | Local verification, tagging, and image publishing |
| [Contributing](../CONTRIBUTING.md) | Local `make ci` checks, CI lanes, and repo rules |

