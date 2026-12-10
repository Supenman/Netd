use std::ffi::{OsStr, c_void};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::windows::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_CTX_WINSTATION_NOT_FOUND, ERROR_NO_TOKEN, LocalFree},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetSecurityInfo,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, WRITE_DAC,
    },
    System::{
        RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the allocation was returned by a Win32 LocalAlloc-based API.
        unsafe { LocalFree(self.0) };
    }
}

pub struct SecurityDescriptor(LocalAllocation);

impl SecurityDescriptor {
    pub fn parse(sddl: &str) -> io::Result<Self> {
        let mut descriptor = null_mut();
        // SAFETY: the string is NUL-terminated and the output pointer is valid.
        let success = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(LocalAllocation(descriptor)))
    }

    /// The returned attributes borrow this descriptor and must not outlive it.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }

    pub fn set_pipe_dacl(&self, pipe: &impl AsRawHandle) -> io::Result<()> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = null_mut();
        // SAFETY: the descriptor is valid and the output pointers are writable.
        let success =
            unsafe { GetSecurityDescriptorDacl(self.0.0, &mut present, &mut dacl, &mut defaulted) };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::new(ErrorKind::InvalidData, "missing pipe DACL"));
        }
        // SAFETY: the pipe handle and DACL both remain alive through this call.
        let result = unsafe {
            SetSecurityInfo(
                pipe.as_raw_handle(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        Ok(())
    }

    fn owner_and_dacl(&self) -> io::Result<String> {
        let mut sddl = null_mut();
        // SAFETY: the descriptor is valid and the output pointer is writable.
        let success = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.0.0,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut sddl,
                null_mut(),
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        local_string(sddl)
    }
}

pub fn process_user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a new owned token handle.
    token_user_sid(unsafe { OwnedHandle::from_raw_handle(token) })
}

pub fn active_console_user_sid() -> io::Result<Option<String>> {
    // SAFETY: this call has no pointer arguments.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return Ok(None);
    }
    let mut token = null_mut();
    // SAFETY: the token handle output points to writable memory.
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_NO_TOKEN | ERROR_CTX_WINSTATION_NOT_FOUND) => Ok(None),
            _ => Err(error),
        };
    }
    // SAFETY: WTSQueryUserToken returned a new owned token handle.
    token_user_sid(unsafe { OwnedHandle::from_raw_handle(token) }).map(Some)
}

fn token_user_sid(token: OwnedHandle) -> io::Result<String> {
    let mut size = 0;
    // SAFETY: a zero-length output buffer asks for the required size.
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0_usize; (size as usize).div_ceil(size_of::<usize>())];
    // SAFETY: the allocated buffer has at least size bytes and TOKEN_USER alignment.
    let success = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sid = null_mut();
    // SAFETY: successful TokenUser output starts with TOKEN_USER and owns the SID
    // bytes for the duration of this call.
    let success = unsafe {
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &mut sid)
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    local_string(sid)
}

pub fn ensure_journal_directory(journal: &Path, service: bool) -> io::Result<()> {
    const SERVICE_DIRECTORY: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const CONSOLE_DIRECTORY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    let directory = journal
        .parent()
        .expect("absolute journal path has a parent");
    let path = wide(directory.as_os_str());
    let descriptor = SecurityDescriptor::parse(if service {
        SERVICE_DIRECTORY
    } else {
        CONSOLE_DIRECTORY
    })?;

    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            // SAFETY: the path and descriptor are valid for this synchronous call.
            if unsafe { CreateDirectoryW(path.as_ptr(), &descriptor.attributes()) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                    return Err(directory_error("create directory", error));
                }
            }
            fs::symlink_metadata(directory).map_err(|error| directory_error("inspect directory", error))?
        }
        Err(error) => return Err(directory_error("inspect directory", error)),
    };

    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Netd journal directory is not a regular directory",
        ));
    }
    let mut existing = null_mut();
    // SAFETY: the API allocates the descriptor and writes its address to existing.
    let result = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut existing,
        )
    };
    if result != 0 {
        return Err(directory_error("read permissions", io::Error::from_raw_os_error(result as i32)));
    }
    let existing = SecurityDescriptor(LocalAllocation(existing)).owner_and_dacl()?;
    let (owner, dacl) = existing.split_once("D:").unwrap_or_default();
    let trusted_owner = matches!(owner, "O:SY" | "O:BA");
    // icacls may put either full-access ACE first. Auto-inheritance
    // bookkeeping does not change the protected ACL.
    let dacl = dacl.strip_prefix("PAI").or_else(|| dacl.strip_prefix('P'));
    let private = matches!(dacl, Some(
        "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" | "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
    ));
    if !trusted_owner || !private {
        if trusted_owner {
            // Directory was created by an elevated installer/setup script with inherited
            // ProgramData ACLs; atomically harden it to the protected private DACL.
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl = null_mut();
            // SAFETY: descriptor is valid and output pointers are writable.
            let ok = unsafe {
                GetSecurityDescriptorDacl(descriptor.0.0, &mut present, &mut dacl, &mut defaulted)
            };
            if ok == 0 || present == 0 || dacl.is_null() {
                return Err(io::Error::last_os_error());
            }
            let dir_handle = OpenOptions::new()
                .access_mode(WRITE_DAC)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(directory)
                .map_err(|error| directory_error("open directory for permission update", error))?;
            // SAFETY: dir_handle and dacl remain alive across the call.
            let set_res = unsafe {
                SetSecurityInfo(
                    dir_handle.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                )
            };
            if set_res != 0 {
                return Err(directory_error("protect directory permissions", io::Error::from_raw_os_error(set_res as i32)));
            }
        } else {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Netd journal directory must be owned by SYSTEM or Administrators with a private ACL",
            ));
        }
    }

    let sidecars_dir = directory.join("sidecars");
    match fs::symlink_metadata(&sidecars_dir) {
        Ok(meta)
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Netd sidecars directory is not a regular directory",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    for path in [
        journal.to_path_buf(),
        journal.with_extension("lock"),
        journal.with_extension("json.tmp"),
        journal.with_file_name("service-error.log"),
        journal.with_file_name("netd.local.toml"),
        journal.with_file_name("netd.local.toml.tmp"),
        journal.with_file_name("netd.local.apply.tmp"),
        journal.with_file_name("wintun.dll"),
        sidecars_dir.join("xray.local.json"),
        sidecars_dir.join("xray.local.json.tmp"),
        sidecars_dir.join("xray.local.apply.tmp"),
        sidecars_dir.join("xray.local.json.ifbind.tmp"),
        sidecars_dir.join("engine.local.json"),
        sidecars_dir.join("engine.local.apply.tmp"),
        sidecars_dir.join("engine.local.json.ifbind.tmp"),
        sidecars_dir.join("sidecar.stderr.log"),
    ] {
        match fs::symlink_metadata(path) {
            Ok(metadata)
                if !metadata.is_file()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "invalid file in Netd journal directory",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if let Ok(entries) = fs::read_dir(&sidecars_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "invalid file or reparse point in Netd sidecars directory",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn directory_error(operation: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{operation}: {error}"))
}

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn local_string(value: *mut u16) -> io::Result<String> {
    let _allocation = LocalAllocation(value.cast());
    // SAFETY: the successful Win32 conversion returned an allocated, NUL-terminated string.
    unsafe {
        let len = (0..).take_while(|&i| *value.add(i) != 0).count();
        String::from_utf16(std::slice::from_raw_parts(value, len))
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
    }
}
