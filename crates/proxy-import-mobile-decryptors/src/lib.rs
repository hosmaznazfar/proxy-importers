//! Third-party MIT-licensed decoder implementations, isolated from the shared model.
//! Importer crates consume these decoders behind compile-time format features.

#[cfg(feature = "ehi")]
pub mod ehi;

#[cfg(feature = "hc")]
pub mod hc;

#[cfg(feature = "hc")]
pub mod hc_legacy_manual;

#[cfg(feature = "ha-tunnel")]
pub mod ha_tunnel;
