use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ};

const MAX_SIDECAR_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarManifest {
    pub name: String,
    pub version: String,
    pub license: String,
    pub executable_rel_path: String,
    pub sha256: String,
}

impl SidecarManifest {
    pub fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sidecar manifest must be a regular file",
            ));
        }
        let mut text = String::new();
        File::open(path)?
            .take(64 * 1024 + 1)
            .read_to_string(&mut text)?;
        if text.len() > 64 * 1024 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "sidecar manifest is too large",
            ));
        }
        let clean = text.trim_start_matches('\u{feff}');
        let manifest: Self = serde_json::from_str(clean)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.name.trim().is_empty()
            || self.version.trim().is_empty()
            || self.license.trim().is_empty()
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "sidecar manifest metadata fields must be non-empty",
            ));
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "sidecar manifest sha256 must be a 64-character hex string",
            ));
        }
        let rel = Path::new(&self.executable_rel_path);
        if rel.is_absolute()
            || rel.as_os_str().is_empty()
            || !rel
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "sidecar executable_rel_path must be a clean relative path without traversal",
            ));
        }
        Ok(())
    }
}

/// Holds a read-shared handle to the verified binary until launch so an
/// attacker cannot swap or delete the executable between hash check and spawn.
#[derive(Debug)]
pub struct VerifiedBinary {
    pub path: PathBuf,
    _guard: File,
}

pub fn verify_binary(protected_dir: &Path, manifest: &SidecarManifest) -> io::Result<VerifiedBinary> {
    manifest.validate()?;
    if !protected_dir.is_absolute() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "protected_dir must be an absolute path",
        ));
    }
    let dir_meta = fs::symlink_metadata(protected_dir)?;
    if !dir_meta.is_dir() || dir_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "sidecar protected_dir must be a regular directory",
        ));
    }

    // Reject any intermediate directory reparse points along executable_rel_path.
    let mut walk = protected_dir.to_path_buf();
    let rel = Path::new(&manifest.executable_rel_path);
    let components: Vec<_> = rel.components().collect();
    for component in &components[..components.len().saturating_sub(1)] {
        walk.push(component);
        let meta = fs::symlink_metadata(&walk)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sidecar intermediate directory must be a regular directory",
            ));
        }
    }

    let path = protected_dir.join(rel);
    let file_meta = fs::symlink_metadata(&path)?;
    if !file_meta.is_file() || file_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "sidecar executable must be a regular file",
        ));
    }
    if file_meta.len() == 0 || file_meta.len() > MAX_SIDECAR_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "sidecar executable size is out of allowed bounds",
        ));
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    let mut backoff = std::time::Duration::from_millis(20);
    let mut file = loop {
        match OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
        {
            Ok(f) => break f,
            Err(err)
                if matches!(err.raw_os_error(), Some(5 | 32))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(std::time::Duration::from_millis(200));
            }
            Err(err) => return Err(err),
        }
    };

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = format!("{:x}", hasher.finalize());
    if !digest.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "sidecar executable SHA-256 mismatch",
        ));
    }

    Ok(VerifiedBinary { path, _guard: file })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn verifies_matching_binary_and_rejects_tampering() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("core.exe");
        let payload = b"fake-core-binary-v1";
        fs::write(&bin, payload).unwrap();
        let hash = format!("{:x}", Sha256::digest(payload));

        let manifest = SidecarManifest {
            name: "xray-core".to_owned(),
            version: "1.8.0".to_owned(),
            license: "MPL-2.0".to_owned(),
            executable_rel_path: "core.exe".to_owned(),
            sha256: hash,
        };
        let verified = verify_binary(dir.path(), &manifest).unwrap();
        assert_eq!(verified.path, bin);
        drop(verified);

        fs::write(&bin, b"tampered-binary").unwrap();
        let error = verify_binary(dir.path(), &manifest).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_path_traversal_and_invalid_hashes() {
        let bad_path = SidecarManifest {
            name: "core".to_owned(),
            version: "1.0".to_owned(),
            license: "MIT".to_owned(),
            executable_rel_path: "..\\evil.exe".to_owned(),
            sha256: "0".repeat(64),
        };
        assert_eq!(bad_path.validate().unwrap_err().kind(), ErrorKind::InvalidInput);

        let bad_hash = SidecarManifest {
            name: "core".to_owned(),
            version: "1.0".to_owned(),
            license: "MIT".to_owned(),
            executable_rel_path: "core.exe".to_owned(),
            sha256: "not-a-sha256".to_owned(),
        };
        assert_eq!(bad_hash.validate().unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn reads_utf8_bom_prefixed_manifest() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("xray.manifest.json");
        let content = format!(
            "\u{feff}{{\"name\":\"xray-core\",\"version\":\"25.3.6\",\"license\":\"MPL-2.0\",\"executable_rel_path\":\"sidecars/xray.exe\",\"sha256\":\"{}\"}}",
            "a".repeat(64)
        );
        fs::write(&path, content.as_bytes()).unwrap();
        let parsed = SidecarManifest::read(&path).unwrap();
        assert_eq!(parsed.name, "xray-core");
    }
}
