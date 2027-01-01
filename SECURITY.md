# Security Policy

## Supported Versions

`garden` targets **Go 1.25+** for the zero-dependency core library (`github.com/empijei/garden`) and `tools/reporting/` module, and **Go 1.26+** for the standalone `tools/` tooling module (`gardenlint`, `gardenmigrate`, `gardenreview`).

## Reporting a Vulnerability

If you discover a security bypass in any `garden` package, sealed-type boundary, or `gardenlint` static check, please report it privately via GitHub Security Advisories rather than opening a public issue.

Please include:
- A minimal Go reproducer (or `compiletest` / `analysistest` snippet).
- The affected package or analyzer rule.
- Your Go version (`go version`).
