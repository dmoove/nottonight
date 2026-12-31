<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/nottonight-logo-dark.svg">
    <img src="docs/logo/nottonight-logo-light.svg" alt="NotTonight" width="420">
  </picture>
</p>

# NotTonight

A local credential broker for coding agents: read-only by default, everything else needs your yes.

> **Status: preview, nothing works yet.** Do not use it against accounts you care about.

- NotTonight assumes that whoever approves a request understands the IAM policy being shown.
- Approval grants permissions for a time, not one command.

See the [spec](docs/spec.md) and the [internal architecture](docs/architecture.md).

License: [Apache 2.0](LICENSE)
