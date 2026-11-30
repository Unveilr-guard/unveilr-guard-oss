# Architecture

See [docs/architecture/OSS_ARCHITECTURE.md](docs/architecture/OSS_ARCHITECTURE.md).

The short version: one local binary, a deterministic policy engine, a stdio MCP proxy that can refuse a tool call before writing it to the child, and a hash-chained evidence file. Enterprise services are optional and explicit.
