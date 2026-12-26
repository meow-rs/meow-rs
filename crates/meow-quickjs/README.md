# meow-quickjs

This crate embeds [QuickJS-NG v0.19.0](https://github.com/quickjs-ng/quickjs/tree/1be9d97be830a174ac53ff64fa3d819d264c62df)
with a Rust standard-library wrapper. The files in `vendor/` are exact copies
of the upstream MIT license, the four core C sources from the upstream
`qjs_sources` list and their headers. Update them together, including the
generated builtin headers. The CLI, libc modules and module loaders are
excluded. The build runs offline with a C11 compiler and archiver.

Run `cargo test -p meow-quickjs` on Linux or macOS. The Meow HTTP processor
selects this engine on Linux. Each call owns a fresh runtime on its calling
thread. Hosts should bound their own work against the same deadline since
the engine polls for interruptions only while running JavaScript.
