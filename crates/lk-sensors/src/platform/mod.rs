//! What differs between macOS and Linux outside the sensors: where things
//! live, who is logged in, and a few system calls. Both files offer the same
//! names, so the rest of the code doesn't need to ask which system it's on.

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("Leakky runs on macOS and Linux only");

pub use imp::*;
