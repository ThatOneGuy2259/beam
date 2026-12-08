//! The Beam desktop app, an egui client of `beam-proto`.
//!
//! Split into a library and a thin `main.rs` so tests in other crates (the CLI
//! interop test) can run the app headlessly.

mod app;

pub use app::BeamApp;
