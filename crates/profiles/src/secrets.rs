use std::io::{self, ErrorKind};

use serde::{Deserialize, Serialize};

use crate::parser::NodeKind;
use crate::store::ProfileStore;

pub const DPAPI_PREFIX: &str = "dpapi:";

pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write zeroes sensitive bytes in-place without compiler elision.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(windows)]
struct ZeroizingBuf(Vec<u8>);

#[cfg(windows)]
impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

#[cfg(windows)]
struct LocalBlobGuard(*mut u8, usize);

#[cfg(windows)]
impl Drop for LocalBlobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            if self.1 > 0 {
                // SAFETY: self.0..self.0+self.1 is valid Heap/LocalAlloc memory from DPAPI until LocalFree.
                zeroize_bytes(unsafe { std::slice::from_raw_parts_mut(self.0, self.1) });
            }
            // SAFETY: self.0 was allocated by Windows DPAPI and must be freed via LocalFree.
            unsafe { windows_sys::Win32::Foundation::LocalFree(self.0.cast()) };
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(any(windows, test))]
pub(crate) fn hex_decode(hex: &str) -> io::Result<Vec<u8>> {
    fn hex_nibble(b: u8) -> io::Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid dpapi hex character",
            )),
        }
    }
    if !hex.len().is_multiple_of(2) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid dpapi hex length",
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(windows)]
pub(crate) fn protect_secret(plain: &str) -> io::Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) {
        return Ok(plain.to_owned());
    }
    let mut input_bytes = ZeroizingBuf(plain.as_bytes().to_vec());
    let cb_data = u32::try_from(input_bytes.0.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "secret too large for DPAPI"))?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: input_bytes.0.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: valid input/output CRYPT_INTEGER_BLOB pointers; LocalBlobGuard frees out_blob.pbData.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _out_guard = LocalBlobGuard(out_blob.pbData, out_blob.cbData as usize);
    if out_blob.cbData == 0 || out_blob.pbData.is_null() {
        return Err(io::Error::other("DPAPI encryption returned empty output blob"));
    }
    // SAFETY: out_blob.pbData is valid for out_blob.cbData bytes until _out_guard drops.
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    Ok(format!("{DPAPI_PREFIX}{}", hex_encode(slice)))
}

#[cfg(windows)]
pub(crate) fn unprotect_secret(stored: &str) -> io::Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    let Some(hex) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_owned());
    };
    let mut cipher = ZeroizingBuf(hex_decode(hex)?);
    let cb_data = u32::try_from(cipher.0.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "dpapi blob too large"))?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: cipher.0.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: valid input/output CRYPT_INTEGER_BLOB pointers; LocalBlobGuard zeroes and frees out_blob.pbData.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "DPAPI decryption failed (profile sealed by another Windows user/machine)",
        ));
    }
    let _out_guard = LocalBlobGuard(out_blob.pbData, out_blob.cbData as usize);
    if out_blob.cbData == 0 || out_blob.pbData.is_null() {
        return Ok(String::new());
    }
    // SAFETY: out_blob.pbData is valid for out_blob.cbData bytes until _out_guard drops.
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

#[cfg(not(windows))]
pub(crate) fn protect_secret(plain: &str) -> io::Result<String> {
    Ok(plain.to_owned())
}

#[cfg(not(windows))]
pub(crate) fn unprotect_secret(stored: &str) -> io::Result<String> {
    if stored.starts_with(DPAPI_PREFIX) {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "cannot decrypt Windows DPAPI secret on non-Windows platform",
        ));
    }
    Ok(stored.to_owned())
}

fn apply_str(val: &mut String, f: &mut impl FnMut(&str) -> io::Result<String>) -> io::Result<()> {
    if !val.is_empty() {
        *val = f(val)?;
    }
    Ok(())
}

fn apply_opt(
    val: &mut Option<String>,
    f: &mut impl FnMut(&str) -> io::Result<String>,
) -> io::Result<()> {
    if let Some(inner) = val.as_mut() {
        if !inner.is_empty() {
            *inner = f(inner)?;
        }
    }
    Ok(())
}

pub(crate) fn transform_store_secrets<F>(store: &mut ProfileStore, mut f: F) -> io::Result<()>
where
    F: FnMut(&str) -> io::Result<String>,
{
    for node in &mut store.nodes {
        match &mut node.kind {
            NodeKind::Socks5 { password, .. } | NodeKind::Http { password, .. } => {
                apply_opt(password, &mut f)?;
            }
            NodeKind::Vless { uuid, .. } | NodeKind::Vmess { uuid, .. } => {
                apply_str(uuid, &mut f)?;
            }
            NodeKind::Trojan { password, .. }
            | NodeKind::Shadowsocks { password, .. }
            | NodeKind::AnyTls { password, .. } => {
                apply_str(password, &mut f)?;
            }
            NodeKind::WireGuard { secret_key, .. } => {
                apply_str(secret_key, &mut f)?;
            }
            NodeKind::Hysteria2 {
                password,
                obfs_password,
                ..
            } => {
                apply_str(password, &mut f)?;
                apply_opt(obfs_password, &mut f)?;
            }
            NodeKind::Tuic { uuid, password, .. } => {
                apply_str(uuid, &mut f)?;
                apply_str(password, &mut f)?;
            }
            NodeKind::ShadowTls {
                password,
                inner_password,
                ..
            } => {
                apply_str(password, &mut f)?;
                apply_opt(inner_password, &mut f)?;
            }
            NodeKind::Hysteria1 { auth, obfs, .. } => {
                apply_str(auth, &mut f)?;
                apply_opt(obfs, &mut f)?;
            }
            NodeKind::Ssh {
                password,
                private_key,
                private_key_passphrase,
                ..
            } => {
                apply_opt(password, &mut f)?;
                apply_opt(private_key, &mut f)?;
                apply_opt(private_key_passphrase, &mut f)?;
            }
            NodeKind::Masque { private_key, .. } => {
                apply_str(private_key, &mut f)?;
            }
        }
    }
    for sub in &mut store.subscriptions {
        apply_str(&mut sub.url, &mut f)?;
    }
    apply_opt(&mut store.routing.lan_auth_pass, &mut f)?;
    Ok(())
}

pub(crate) fn seal_store_secrets(store: &mut ProfileStore) -> io::Result<()> {
    transform_store_secrets(store, protect_secret)
}

pub(crate) fn unseal_store_secrets(store: &mut ProfileStore) -> io::Result<()> {
    transform_store_secrets(store, unprotect_secret)
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn base64_decode(input: &str) -> io::Result<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid base64 length",
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let pad = if chunk[2] == b'=' && chunk[3] == b'=' {
            2
        } else if chunk[3] == b'=' {
            1
        } else {
            0
        };
        if !is_last && pad > 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid base64 padding",
            ));
        }
        let a = val(chunk[0]).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad base64"))?;
        let b = val(chunk[1]).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad base64"))?;
        let c = if pad == 2 {
            0
        } else {
            val(chunk[2]).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad base64"))?
        };
        let d = if pad >= 1 {
            0
        } else {
            val(chunk[3]).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad base64"))?
        };
        if pad == 1 && (c & 0x03) != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid base64 trailing bits",
            ));
        }
        if pad == 2 && (b & 0x0f) != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid base64 trailing bits",
            ));
        }
        let n = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

pub const ENCRYPTED_BACKUP_FORMAT: &str = "netd-encrypted-backup-v1";
#[cfg(windows)]
const BACKUP_KDF_ITERATIONS: u32 = 600_000;

#[derive(Debug, Clone, Deserialize, Serialize)]
struct EncryptedBackupEnvelope {
    format: String,
    kdf: String,
    iterations: u32,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    tag_b64: String,
    ciphertext_b64: String,
}

#[derive(Deserialize)]
struct FormatProbe {
    #[serde(default)]
    format: Option<String>,
}

pub fn is_encrypted_backup(raw: &str) -> bool {
    serde_json::from_str::<FormatProbe>(raw)
        .ok()
        .and_then(|p| p.format)
        .is_some_and(|f| f == ENCRYPTED_BACKUP_FORMAT)
}

#[cfg(windows)]
mod cng {
    use std::io::{self, ErrorKind};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_AES_ALGORITHM, BCRYPT_ALG_HANDLE, BCRYPT_ALG_HANDLE_HMAC_FLAG,
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        BCRYPT_CHAIN_MODE_GCM, BCRYPT_CHAINING_MODE, BCRYPT_KEY_HANDLE, BCRYPT_SHA256_ALGORITHM,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptCloseAlgorithmProvider, BCryptDecrypt,
        BCryptDeriveKeyPBKDF2, BCryptDestroyKey, BCryptEncrypt, BCryptGenRandom,
        BCryptGenerateSymmetricKey, BCryptOpenAlgorithmProvider, BCryptSetProperty,
    };

    use super::{ZeroizingBuf, zeroize_bytes};

    struct AlgGuard(BCRYPT_ALG_HANDLE);
    impl Drop for AlgGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 was returned by BCryptOpenAlgorithmProvider.
                unsafe {
                    BCryptCloseAlgorithmProvider(self.0, 0);
                }
            }
        }
    }

    struct KeyGuard(BCRYPT_KEY_HANDLE);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 was returned by BCryptGenerateSymmetricKey.
                unsafe {
                    BCryptDestroyKey(self.0);
                }
            }
        }
    }

    // Declaration order drops `key` before `_alg`.
    struct AesGcmKey {
        key: KeyGuard,
        _alg: AlgGuard,
    }

    struct ZeroizingKey([u8; 32]);
    impl Drop for ZeroizingKey {
        fn drop(&mut self) {
            zeroize_bytes(&mut self.0);
        }
    }

    fn check_status(status: i32, ctx: &str) -> io::Result<()> {
        if status >= 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!("{ctx}: NTSTATUS 0x{status:08x}")))
        }
    }

    pub(super) fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
        let len = u32::try_from(buf.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "random buffer too large"))?;
        // SAFETY: buf points to valid writable memory for len bytes.
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                buf.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        check_status(status, "BCryptGenRandom")
    }

    fn derive_pbkdf2_key(
        passphrase: &[u8],
        salt: &[u8],
        iterations: u32,
    ) -> io::Result<ZeroizingKey> {
        let pass_len = u32::try_from(passphrase.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "passphrase too large"))?;
        let salt_len = u32::try_from(salt.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "salt too large"))?;

        let mut prf: BCRYPT_ALG_HANDLE = null_mut();
        // SAFETY: opening SHA256 HMAC provider for PBKDF2.
        let status = unsafe {
            BCryptOpenAlgorithmProvider(
                &mut prf,
                BCRYPT_SHA256_ALGORITHM,
                null(),
                BCRYPT_ALG_HANDLE_HMAC_FLAG,
            )
        };
        check_status(status, "BCryptOpenAlgorithmProvider(SHA256-HMAC)")?;
        let _prf_guard = AlgGuard(prf);

        let mut key = ZeroizingKey([0u8; 32]);
        // SAFETY: prf is open, passphrase/salt/key pointers and sizes are valid.
        let status = unsafe {
            BCryptDeriveKeyPBKDF2(
                prf,
                if passphrase.is_empty() {
                    null()
                } else {
                    passphrase.as_ptr()
                },
                pass_len,
                if salt.is_empty() { null() } else { salt.as_ptr() },
                salt_len,
                u64::from(iterations),
                key.0.as_mut_ptr(),
                key.0.len() as u32,
                0,
            )
        };
        check_status(status, "BCryptDeriveKeyPBKDF2")?;
        Ok(key)
    }

    fn open_aes_gcm_key(key: &mut ZeroizingKey) -> io::Result<AesGcmKey> {
        let mut aes: BCRYPT_ALG_HANDLE = null_mut();
        // SAFETY: opening AES CNG provider.
        let status = unsafe {
            BCryptOpenAlgorithmProvider(&mut aes, BCRYPT_AES_ALGORITHM, null(), 0)
        };
        check_status(status, "BCryptOpenAlgorithmProvider(AES)")?;
        let aes_guard = AlgGuard(aes);

        // ChainingModeGCM wide string including trailing NUL terminator (in bytes).
        let mut mode_len = 0usize;
        // SAFETY: BCRYPT_CHAIN_MODE_GCM is a static NUL-terminated PCWSTR constant.
        let mode_bytes_len = unsafe {
            while *BCRYPT_CHAIN_MODE_GCM.add(mode_len) != 0 {
                mode_len += 1;
            }
            ((mode_len + 1) * size_of::<u16>()) as u32
        };
        // SAFETY: aes is valid and BCRYPT_CHAIN_MODE_GCM points to mode_bytes_len bytes.
        let status = unsafe {
            BCryptSetProperty(
                aes,
                BCRYPT_CHAINING_MODE,
                BCRYPT_CHAIN_MODE_GCM.cast::<u8>(),
                mode_bytes_len,
                0,
            )
        };
        check_status(status, "BCryptSetProperty(ChainingModeGCM)")?;

        let mut hkey: BCRYPT_KEY_HANDLE = null_mut();
        // SAFETY: aes has GCM mode set and key.0 holds 32 bytes.
        let status = unsafe {
            BCryptGenerateSymmetricKey(
                aes,
                &mut hkey,
                null_mut(),
                0,
                key.0.as_ptr(),
                key.0.len() as u32,
                0,
            )
        };
        zeroize_bytes(&mut key.0);
        check_status(status, "BCryptGenerateSymmetricKey")?;
        Ok(AesGcmKey {
            key: KeyGuard(hkey),
            _alg: aes_guard,
        })
    }

    pub(super) fn aes_gcm_encrypt(
        passphrase: &[u8],
        salt: &[u8],
        iterations: u32,
        nonce: &mut [u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> io::Result<(Vec<u8>, [u8; 16])> {
        let aad_len = u32::try_from(aad.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "AAD too large"))?;
        let pt_len = u32::try_from(plaintext.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "plaintext too large for CNG"))?;

        let mut key = derive_pbkdf2_key(passphrase, salt, iterations)?;
        let aes_key = open_aes_gcm_key(&mut key)?;
        let mut tag = [0u8; 16];
        // SAFETY: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO is POD.
        let mut auth_info: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = unsafe { std::mem::zeroed() };
        auth_info.cbSize = size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32;
        auth_info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
        auth_info.pbNonce = nonce.as_mut_ptr();
        auth_info.cbNonce = nonce.len() as u32;
        auth_info.pbAuthData = if aad.is_empty() {
            null_mut()
        } else {
            aad.as_ptr().cast_mut()
        };
        auth_info.cbAuthData = aad_len;
        auth_info.pbTag = tag.as_mut_ptr();
        auth_info.cbTag = tag.len() as u32;

        let mut ct = vec![0u8; plaintext.len().max(1)];
        let ct_len = u32::try_from(ct.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "ciphertext buffer too large"))?;
        let mut out_len: u32 = 0;
        // SAFETY: auth_info, key handle, and buffers stay alive for synchronous BCryptEncrypt call.
        let status = unsafe {
            BCryptEncrypt(
                aes_key.key.0,
                if plaintext.is_empty() {
                    null()
                } else {
                    plaintext.as_ptr()
                },
                pt_len,
                std::ptr::from_mut(&mut auth_info).cast(),
                null_mut(),
                0,
                ct.as_mut_ptr(),
                ct_len,
                &mut out_len,
                0,
            )
        };
        check_status(status, "BCryptEncrypt")?;
        ct.truncate(out_len as usize);
        Ok((ct, tag))
    }

    pub(super) fn aes_gcm_decrypt(
        passphrase: &[u8],
        salt: &[u8],
        iterations: u32,
        nonce: &mut [u8; 12],
        aad: &[u8],
        tag: &mut [u8; 16],
        ciphertext: &[u8],
    ) -> io::Result<ZeroizingBuf> {
        let aad_len = u32::try_from(aad.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "AAD too large"))?;
        let ct_len = u32::try_from(ciphertext.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "ciphertext too large for CNG"))?;

        let mut key = derive_pbkdf2_key(passphrase, salt, iterations)?;
        let aes_key = open_aes_gcm_key(&mut key)?;
        // SAFETY: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO is POD.
        let mut auth_info: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = unsafe { std::mem::zeroed() };
        auth_info.cbSize = size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32;
        auth_info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
        auth_info.pbNonce = nonce.as_mut_ptr();
        auth_info.cbNonce = nonce.len() as u32;
        auth_info.pbAuthData = if aad.is_empty() {
            null_mut()
        } else {
            aad.as_ptr().cast_mut()
        };
        auth_info.cbAuthData = aad_len;
        auth_info.pbTag = tag.as_mut_ptr();
        auth_info.cbTag = tag.len() as u32;

        let mut pt = ZeroizingBuf(vec![0u8; ciphertext.len().max(1)]);
        let pt_buf_len = u32::try_from(pt.0.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "plaintext buffer too large"))?;
        let mut out_len: u32 = 0;
        // SAFETY: auth_info, key handle, and buffers stay alive for synchronous BCryptDecrypt call.
        let status = unsafe {
            BCryptDecrypt(
                aes_key.key.0,
                if ciphertext.is_empty() {
                    null()
                } else {
                    ciphertext.as_ptr()
                },
                ct_len,
                std::ptr::from_mut(&mut auth_info).cast(),
                null_mut(),
                0,
                pt.0.as_mut_ptr(),
                pt_buf_len,
                &mut out_len,
                0,
            )
        };
        if status < 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "incorrect backup passphrase or corrupted encrypted backup",
            ));
        }
        pt.0.truncate(out_len as usize);
        Ok(pt)
    }
}

pub fn encrypt_backup_payload(plaintext_json: &str, passphrase: &str) -> io::Result<String> {
    if passphrase.trim().is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "backup passphrase cannot be empty",
        ));
    }
    #[cfg(windows)]
    {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        cng::random_bytes(&mut salt)?;
        cng::random_bytes(&mut nonce)?;
        let (ct, tag) = cng::aes_gcm_encrypt(
            passphrase.as_bytes(),
            &salt,
            BACKUP_KDF_ITERATIONS,
            &mut nonce,
            ENCRYPTED_BACKUP_FORMAT.as_bytes(),
            plaintext_json.as_bytes(),
        )?;
        let envelope = EncryptedBackupEnvelope {
            format: ENCRYPTED_BACKUP_FORMAT.to_owned(),
            kdf: "pbkdf2-hmac-sha256".to_owned(),
            iterations: BACKUP_KDF_ITERATIONS,
            cipher: "aes-256-gcm".to_owned(),
            salt_b64: base64_encode(&salt),
            nonce_b64: base64_encode(&nonce),
            tag_b64: base64_encode(&tag),
            ciphertext_b64: base64_encode(&ct),
        };
        serde_json::to_string_pretty(&envelope).map_err(io::Error::other)
    }
    #[cfg(not(windows))]
    {
        let _ = plaintext_json;
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "encrypted cloud backup requires Windows CNG",
        ))
    }
}

pub fn decrypt_backup_payload(raw: &str, passphrase: &str) -> io::Result<String> {
    let env: EncryptedBackupEnvelope = serde_json::from_str(raw)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("invalid backup envelope: {e}")))?;
    if env.format != ENCRYPTED_BACKUP_FORMAT
        || env.kdf != "pbkdf2-hmac-sha256"
        || env.cipher != "aes-256-gcm"
        || !(10_000..=2_000_000).contains(&env.iterations)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "unsupported encrypted backup envelope parameters",
        ));
    }
    let salt = base64_decode(&env.salt_b64)?;
    let nonce_vec = base64_decode(&env.nonce_b64)?;
    let tag_vec = base64_decode(&env.tag_b64)?;
    let ciphertext = base64_decode(&env.ciphertext_b64)?;
    if salt.len() != 16 || nonce_vec.len() != 12 || tag_vec.len() != 16 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid encrypted backup nonce/salt/tag size",
        ));
    }
    if passphrase.trim().is_empty() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "cloud backup is encrypted; enter backup passphrase",
        ));
    }
    #[cfg(windows)]
    {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&tag_vec);
        let pt = cng::aes_gcm_decrypt(
            passphrase.as_bytes(),
            &salt,
            env.iterations,
            &mut nonce,
            ENCRYPTED_BACKUP_FORMAT.as_bytes(),
            &mut tag,
            &ciphertext,
        )?;
        std::str::from_utf8(&pt.0)
            .map(str::to_owned)
            .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
    }
    #[cfg(not(windows))]
    {
        let _ = (salt, ciphertext);
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "encrypted cloud backup requires Windows CNG",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::NodeProfile;
    use crate::store::SubscriptionSource;

    const MOCK_PREFIX: &str = "mock:";

    fn mock_seal(plain: &str) -> io::Result<String> {
        if plain.starts_with(MOCK_PREFIX) {
            return Ok(plain.to_owned());
        }
        Ok(format!("{MOCK_PREFIX}{}", hex_encode(plain.as_bytes())))
    }

    fn mock_unseal(stored: &str) -> io::Result<String> {
        let Some(hex) = stored.strip_prefix(MOCK_PREFIX) else {
            return Ok(stored.to_owned());
        };
        let bytes = hex_decode(hex)?;
        String::from_utf8(bytes).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
    }

    #[test]
    fn transform_store_secrets_covers_all_node_kinds_subscriptions_and_lan_pass() {
        let mut store = ProfileStore::default();
        store.routing.lan_auth_user = Some("lanuser".to_owned());
        store.routing.lan_auth_pass = Some("lan-pass-123".to_owned());
        store.subscriptions.push(SubscriptionSource {
            id: "sub-1".to_owned(),
            name: "Sub".to_owned(),
            url: "https://example.com/sub?token=secret-sub-tok".to_owned(),
            last_updated_secs: 100,
            traffic: None,
            import_route_groups: true,
        });

        let base = |id: &str, kind: NodeKind| NodeProfile {
            id: id.to_owned(),
            name: format!("Node-{id}"),
            host: "edge.example.com".to_owned(),
            port: 443,
            source_id: Some("sub-1".to_owned()),
            dialer_proxy_id: None,
            kind,
        };

        store.nodes = vec![
            base(
                "n1",
                NodeKind::Socks5 {
                    username: Some("u-socks".to_owned()),
                    password: Some("pw-socks".to_owned()),
                    tls: false,
                    sni: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n2",
                NodeKind::Vless {
                    uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                    flow: None,
                    security: Some("tls".to_owned()),
                    sni: None,
                    network: None,
                    encryption: None,
                    alpn: Vec::new(),
                    xhttp_mode: None,
                    grpc_multi_mode: false,
                    public_key: None,
                    short_id: None,
                    fingerprint: None,
                    spider_x: None,
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n3",
                NodeKind::Vmess {
                    uuid: "22222222-3333-4444-5555-666666666666".to_owned(),
                    alter_id: 0,
                    cipher: None,
                    security: None,
                    sni: None,
                    alpn: Vec::new(),
                    grpc_multi_mode: false,
                    network: None,
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                    fingerprint: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n4",
                NodeKind::Trojan {
                    password: "pw-trojan".to_owned(),
                    sni: None,
                    alpn: Vec::new(),
                    grpc_multi_mode: false,
                    network: None,
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                    fingerprint: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n5",
                NodeKind::Shadowsocks {
                    method: "aes-256-gcm".to_owned(),
                    password: "pw-ss".to_owned(),
                    plugin: None,
                    plugin_opts: None,
                    uot: false,
                },
            ),
            base(
                "n6",
                NodeKind::Http {
                    username: Some("u-http".to_owned()),
                    password: Some(String::new()),
                    tls: true,
                    sni: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n7",
                NodeKind::WireGuard {
                    secret_key: "wg-priv-key".to_owned(),
                    public_key: "wg-pub-key".to_owned(),
                    local_address: None,
                    mtu: None,
                    reserved: None,
                },
            ),
            base(
                "n8",
                NodeKind::Hysteria2 {
                    password: "pw-hy2".to_owned(),
                    sni: None,
                    obfs: Some("salamander".to_owned()),
                    obfs_password: Some("pw-hy2-obfs".to_owned()),
                    mport: None,
                    up_mbps: None,
                    down_mbps: None,
                    pin_sha256: None,
                    allow_insecure: false,
                },
            ),
            base(
                "n9",
                NodeKind::AnyTls {
                    password: "pw-anytls".to_owned(),
                    sni: None,
                    alpn: Vec::new(),
                    fingerprint: None,
                    allow_insecure: false,
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: None,
                },
            ),
            base(
                "n10",
                NodeKind::Tuic {
                    uuid: "33333333-4444-5555-6666-777777777777".to_owned(),
                    password: "pw-tuic".to_owned(),
                    sni: None,
                    alpn: Vec::new(),
                    congestion_control: None,
                    udp_relay_mode: None,
                    zero_rtt: false,
                    allow_insecure: false,
                },
            ),
            base(
                "n11",
                NodeKind::ShadowTls {
                    version: 3,
                    password: "pw-stls".to_owned(),
                    sni: None,
                    fingerprint: None,
                    allow_insecure: false,
                    inner_method: Some("aes-256-gcm".to_owned()),
                    inner_password: Some("pw-stls-inner".to_owned()),
                },
            ),
            base(
                "n12",
                NodeKind::Hysteria1 {
                    auth: "auth-hy1".to_owned(),
                    sni: None,
                    obfs: Some("hy1-obfs".to_owned()),
                    up_mbps: None,
                    down_mbps: None,
                    alpn: Vec::new(),
                    allow_insecure: false,
                },
            ),
            base(
                "n13",
                NodeKind::Ssh {
                    username: "root".to_owned(),
                    password: Some("pw-ssh".to_owned()),
                    private_key: Some("ssh-priv-pem".to_owned()),
                    private_key_passphrase: Some("ssh-passphrase".to_owned()),
                    host_key: Vec::new(),
                },
            ),
            base(
                "n14",
                NodeKind::Masque {
                    private_key: "masque-priv".to_owned(),
                    public_key: "masque-pub".to_owned(),
                    local_address: None,
                    mtu: None,
                    sni: None,
                },
            ),
        ];

        let original = store.clone();
        transform_store_secrets(&mut store, mock_seal).unwrap();
        let sealed_json = serde_json::to_string(&store).unwrap();

        for secret in [
            "pw-socks",
            "11111111-2222-3333-4444-555555555555",
            "22222222-3333-4444-5555-666666666666",
            "pw-trojan",
            "pw-ss",
            "wg-priv-key",
            "pw-hy2",
            "pw-hy2-obfs",
            "pw-anytls",
            "33333333-4444-5555-6666-777777777777",
            "pw-tuic",
            "pw-stls",
            "pw-stls-inner",
            "auth-hy1",
            "hy1-obfs",
            "pw-ssh",
            "ssh-priv-pem",
            "ssh-passphrase",
            "masque-priv",
            "secret-sub-tok",
            "lan-pass-123",
        ] {
            assert!(!sealed_json.contains(secret), "secret `{secret}` leaked in sealed JSON");
        }
        // Non-secret fields and empty strings stay untouched.
        assert!(sealed_json.contains("u-socks"));
        assert!(sealed_json.contains("wg-pub-key"));
        assert!(sealed_json.contains("masque-pub"));
        assert!(sealed_json.contains("lanuser"));
        if let NodeKind::Http { password, .. } = &store.nodes[5].kind {
            assert_eq!(password.as_deref(), Some(""));
        } else {
            panic!("expected http node");
        }

        // Unseal restores exact original store (and idempotent on already-unsealed).
        transform_store_secrets(&mut store, mock_unseal).unwrap();
        assert_eq!(store, original);
        transform_store_secrets(&mut store, mock_unseal).unwrap();
        assert_eq!(store, original);
    }

    #[test]
    fn store_save_and_load_round_trip_with_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut store = ProfileStore::default();
        store.import_text("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443#V1").unwrap();
        store.upsert_subscription("Sub", "https://example.com/sub?t=abc").unwrap();
        store.routing.lan_auth_pass = Some("lanpw".to_owned());
        store.save(&path).unwrap();

        let loaded = ProfileStore::load(&path).unwrap();
        assert_eq!(loaded, store);
    }

    #[test]
    fn hex_decode_rejects_plus_sign_and_odd_length() {
        assert_eq!(hex_decode("deadBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(hex_decode("+a").is_err());
        assert!(hex_decode("-a").is_err());
        assert!(hex_decode("0g").is_err());
        assert!(hex_decode("abc").is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_unprotect_rejects_dpapi_prefix() {
        assert_eq!(
            unprotect_secret("dpapi:deadbeef").unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(unprotect_secret("plain-secret").unwrap(), "plain-secret");
    }

    #[test]
    fn base64_codec_matches_rfc4648_vectors() {
        for (plain, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let encoded = base64_encode(plain.as_bytes());
            assert_eq!(encoded, expected);
            assert_eq!(base64_decode(&encoded).unwrap(), plain.as_bytes());
        }
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("ab*d").is_err());
        assert!(base64_decode("Zh==").is_err());
        assert!(base64_decode("Zm9=").is_err());
        assert!(base64_decode("Zm==Zm9v").is_err());
    }

    #[test]
    fn detects_and_validates_encrypted_backup_envelopes() {
        assert!(!is_encrypted_backup(r#"{"nodes":[],"subscriptions":[]}"#));
        assert!(!is_encrypted_backup("not json"));
        let sample = format!(
            r#"{{
                "format": "{ENCRYPTED_BACKUP_FORMAT}",
                "kdf": "pbkdf2-hmac-sha256",
                "iterations": 210000,
                "cipher": "aes-256-gcm",
                "salt_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
                "nonce_b64": "AAAAAAAAAAAAAAAA",
                "tag_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
                "ciphertext_b64": "AQID"
            }}"#
        );
        assert!(is_encrypted_backup(&sample));
        assert_eq!(
            decrypt_backup_payload(&sample, "").unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        let bad_cipher = sample.replace("aes-256-gcm", "rc4");
        assert_eq!(
            decrypt_backup_payload(&bad_cipher, "pw").unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            encrypt_backup_payload("{}", "   ").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_cng_backup_encryption_roundtrip_and_tamper_rejection() {
        let payload = r#"{"nodes":[{"id":"n1"}],"routing":{"routing_mode":"rule"}}"#;
        let encrypted = encrypt_backup_payload(payload, "correct-horse-battery").unwrap();
        assert!(is_encrypted_backup(&encrypted));
        assert!(!encrypted.contains("correct-horse-battery"));
        assert!(!encrypted.contains("routing_mode"));
        let env: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        assert_eq!(env["iterations"], 600_000);

        let decrypted = decrypt_backup_payload(&encrypted, "correct-horse-battery").unwrap();
        assert_eq!(decrypted, payload);

        assert_eq!(
            decrypt_backup_payload(&encrypted, "wrong-pass")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let mut tampered: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        tampered["ciphertext_b64"] = serde_json::json!(base64_encode(b"tampered"));
        let tampered_raw = serde_json::to_string(&tampered).unwrap();
        assert_eq!(
            decrypt_backup_payload(&tampered_raw, "correct-horse-battery")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
}
