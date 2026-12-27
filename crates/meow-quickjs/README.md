# meow-quickjs

This crate embeds [QuickJS-NG v0.19.0](https://github.com/quickjs-ng/quickjs/tree/1be9d97be830a174ac53ff64fa3d819d264c62df)
with a Rust standard-library wrapper. The files in `vendor/` are exact copies
of the upstream MIT license, the four core C sources from the upstream
`qjs_sources` list and their headers. Update them together, including the
generated builtin headers. The CLI, libc modules and module loaders are
excluded. The build runs offline with a C11 compiler and archiver.
The C bridge includes `quickjs.c` directly to poll the deadline on host
return and re-arm the interrupt counter after expiry. When updating the
engine, verify these two internal hooks and the repeated Promise tests.
For cross-compilation use `cargo zigbuild` or set the target-specific
`CC` and `AR` variables, for example `CC_aarch64_unknown_linux_musl`.
The linker fallback requires a target-prefixed C compiler driver.
Tool arguments and `CFLAGS` use whitespace separation. Use a compiler
wrapper for flags that contain spaces.

Run `cargo test -p meow-quickjs` on Linux or macOS. The Meow HTTP processor
selects this engine on Linux. Each call owns a fresh runtime on its calling
thread. The engine is built without `Atomics`. The deadline is cooperative.
The wrapper checks it between script evaluations and Promise jobs and
before calling the host. QuickJS polls during bytecode execution, but
parsing and native operations such as BigInt arithmetic can overrun the
budget. A blocking host must enforce the same deadline on its own work.

`Limits::run_with_bytes` accepts a bounded optional string or Uint8Array as
the second argument to the host function. The callback receives an owned
byte snapshot and can return JSON, a literal string or a byte array. The
byte cap is independent of the UTF-16 metadata limit. The original
`Limits::run` keeps its single-argument JSON interface.
