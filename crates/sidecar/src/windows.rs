use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_TIMEOUT},
    Security::{
        CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
        SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SetTokenInformation,
        TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel, WinLowLabelSid,
    },
    Storage::FileSystem::{
        CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        SystemServices::SE_GROUP_INTEGRITY,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW, GetCurrentProcess,
            OpenProcessToken, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
            STARTUPINFOW, TerminateProcess, WaitForSingleObject,
        },
    },
};

use crate::VerifiedBinary;

pub struct SpawnConfig {
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub stderr_log: Option<PathBuf>,
}

/// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// When `netd` exits or is force-killed (`taskkill /F`), the Windows kernel
/// automatically terminates all sidecar processes attached to this job.
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    pub fn new() -> io::Result<Self> {
        // SAFETY: creating an anonymous job object with default security.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a valid newly created job handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info is properly sized and initialized for JobObjectExtendedLimitInformation.
        let ok = unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    pub fn assign(&self, process: HANDLE) -> io::Result<()> {
        // SAFETY: both job and process handles are valid.
        let ok = unsafe { AssignProcessToJobObject(self.handle.as_raw_handle(), process) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: job handle is valid.
        let ok = unsafe { TerminateJobObject(self.handle.as_raw_handle(), exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

pub struct SidecarProcess {
    job: JobObject,
    process: OwnedHandle,
    pid: u32,
}

impl SidecarProcess {
    /// Launches a hash-verified sidecar binary with a restricted low-privilege
    /// token, suspended until bound to a `KILL_ON_JOB_CLOSE` Job Object.
    pub fn spawn_restricted(binary: &VerifiedBinary, config: &SpawnConfig) -> io::Result<Self> {
        let token = create_restricted_token()?;
        let job = JobObject::new()?;

        let app_name = wide(binary.path.as_os_str());
        let mut cmd_line = build_command_line(&binary.path, &config.args);
        let work_dir = wide(config.working_dir.as_os_str());

        let stderr_handle = match config.stderr_log.as_deref() {
            Some(path) => open_inheritable_log(path).ok(),
            None => None,
        };

        let mut startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let inherit_handles = if let Some(ref h) = stderr_handle {
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdInput = INVALID_HANDLE_VALUE;
            startup.hStdOutput = h.as_raw_handle();
            startup.hStdError = h.as_raw_handle();
            1
        } else {
            0
        };
        let mut proc_info = PROCESS_INFORMATION::default();

        // SAFETY: all wide strings and optional inherited handles remain alive across the call.
        let ok = unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle(),
                app_name.as_ptr(),
                cmd_line.as_mut_ptr(),
                null(),
                null(),
                inherit_handles,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                null(),
                work_dir.as_ptr(),
                &startup,
                &mut proc_info,
            )
        };
        drop(stderr_handle);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: CreateProcessAsUserW returned owned process and thread handles.
        let process = unsafe { OwnedHandle::from_raw_handle(proc_info.hProcess) };
        let thread = unsafe { OwnedHandle::from_raw_handle(proc_info.hThread) };

        if let Err(error) = job.assign(process.as_raw_handle()) {
            // SAFETY: process handle is valid and not yet bound to the job.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return Err(error);
        }

        // SAFETY: thread handle is valid and suspended.
        let resumed = unsafe { ResumeThread(thread.as_raw_handle()) };
        if resumed == u32::MAX {
            let error = io::Error::last_os_error();
            let _ = job.terminate(1);
            return Err(error);
        }

        Ok(Self {
            job,
            process,
            pid: proc_info.dwProcessId,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn is_running(&self) -> io::Result<bool> {
        // SAFETY: process handle is valid; zero timeout polls liveness without blocking.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) };
        if wait == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(wait == WAIT_TIMEOUT)
    }

    pub fn terminate(&self) -> io::Result<()> {
        let res = self.job.terminate(0);
        // Wait briefly so the OS tears down sockets/ports before any immediate respawn.
        // SAFETY: process handle is valid.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 1500) };
        res
    }
}

fn open_inheritable_log(path: &std::path::Path) -> io::Result<OwnedHandle> {
    let wpath = wide(path.as_os_str());
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: wpath is NUL-terminated and sa is properly initialized.
    let raw = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a valid newly opened file handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

impl Drop for SidecarProcess {
    fn drop(&mut self) {
        let _ = self.job.terminate(0);
    }
}

fn create_restricted_token() -> io::Result<OwnedHandle> {
    let mut current_token = null_mut();
    let access = TOKEN_DUPLICATE
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_QUERY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_PRIVILEGES;
    // SAFETY: GetCurrentProcess returns a valid pseudo handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut current_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: current_token is a newly opened handle.
    let current_token = unsafe { OwnedHandle::from_raw_handle(current_token) };

    let mut restricted = null_mut();
    // SAFETY: stripping privileges into a new restricted primary token.
    let ok = unsafe {
        CreateRestrictedToken(
            current_token.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut restricted,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if restricted.is_null() {
        return Err(io::Error::other("CreateRestrictedToken returned null handle"));
    }
    // SAFETY: restricted is a valid newly created token handle.
    let restricted = unsafe { OwnedHandle::from_raw_handle(restricted) };

    // Lower Mandatory Integrity Level to Low (S-1-16-4096) so the sidecar cannot
    // write to Medium/High/System IL files or registry keys (e.g. C:\ProgramData\Netd)
    // while still being able to read its own config/assets and open sockets.
    let mut low_sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = low_sid.len() as u32;
    // SAFETY: low_sid is sized to SECURITY_MAX_SID_SIZE.
    if unsafe {
        CreateWellKnownSid(
            WinLowLabelSid,
            null_mut(),
            low_sid.as_mut_ptr().cast(),
            &mut sid_size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low_sid.as_mut_ptr().cast(),
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    // SAFETY: restricted is a valid primary token and label references live low_sid.
    if unsafe {
        SetTokenInformation(
            restricted.as_raw_handle(),
            TokenIntegrityLevel,
            std::ptr::from_ref(&label).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(restricted)
}

fn build_command_line(exe: &PathBuf, args: &[String]) -> Vec<u16> {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_arg(&exe.to_string_lossy()));
    for arg in args {
        parts.push(quote_arg(arg));
    }
    let joined = parts.join(" ");
    joined.encode_utf16().chain([0]).collect()
}

fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

