# tiny_http for Beam

This is tiny_http 0.12.0 from crates.io (https://crates.io/crates/tiny_http/0.12.0), copied from the cargo registry. The workspace's `[patch.crates-io]` uses it in place of the published crate. `README.md`, `LICENSE-MIT` and `LICENSE-APACHE` are upstream's. The crate's cargo metadata and `.github` folder were left out.

tiny_http 0.12.0 can't put a timeout on request sockets (upstream issue https://github.com/tiny-http/tiny-http/issues/143), so a client that stops sending holds the thread reading from it for ever. Setting a timeout on the listener doesn't help: on Linux `accept` honours it, and tiny_http's accept thread stops at the first `accept` error.

Changes, each marked "Patched in for Beam":

- `src/lib.rs`: `Server::from_listener_with_timeout` takes a timeout and sets it as the read and write timeout of each accepted socket. The listener gets no timeout. `from_listener` calls it with `None`, so it behaves as before.
- `src/connection.rs`: `Connection::set_timeouts`, used by the above.
- `Cargo.toml`: allows `unused_imports` and `dead_code`, two warnings the upstream code gives with current Rust, so the workspace builds without warnings.
- `src/client.rs`: a read that times out while waiting for a request is answered with 408 for `WouldBlock` as well as `TimedOut`, because Unix reports a socket timeout as `WouldBlock`.

beam-server passes its `SOCKET_TIMEOUT`. To update tiny_http, copy the new release here and apply the same changes, or drop the patch once upstream supports timeouts.
