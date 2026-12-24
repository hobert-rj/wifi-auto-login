//! Core logic for the Wi-Fi captive-portal auto-login manager.
//!
//! All filesystem, network and platform work lives here. Presentation (CLI,
//! TUI, GUI) lives in the sibling crates and only calls this library.

pub mod config;
pub mod daemon;
pub mod logging;
pub mod network;
pub mod pause;
pub mod platform;
pub mod portal;
pub mod util;
