mod manifest;
mod windows;

pub use manifest::{SidecarManifest, VerifiedBinary, verify_binary};
pub use windows::{JobObject, SidecarProcess, SpawnConfig};
