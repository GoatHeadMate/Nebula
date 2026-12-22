//! Nebula unified proxy kernel runtime orchestrating all subsystems.

#![forbid(unsafe_code)]

pub mod kernel;
pub mod log_bus;

pub use kernel::{BoundAddresses, NebulaKernel, RuntimeState};
pub use log_bus::LogBus;
