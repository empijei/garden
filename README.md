# garden

A hardened replacement for the Go standard library.

The name is a pun on **Go harden** (*g-harden* → *garden*)—and because gophers are much safer behind a garden fence.

`garden` mirrors the Go standard library directory tree while replacing injection-prone and unsafe APIs with compile-time safe-by-construction alternatives (inspired by `safesql`), safe defaults, and a companion linter to keep the fence intact.

See [ROADMAP.md](ROADMAP.md) for the planned packages and design.
