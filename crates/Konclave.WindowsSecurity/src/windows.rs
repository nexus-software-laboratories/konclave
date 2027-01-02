use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsRawHandle, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;

use thiserror::Error;
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, INHERITED_ACE, IsValidSid,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// A Windows account or integrity check could not be completed safely.
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WindowsSecurityError {
    /// Windows did not expose the identity required to make an authorization decision.
    #[error("Windows peer identity is unavailable")]
    IdentityUnavailable,

    /// The connected process belongs to another Windows account.
    #[error("Windows peer belongs to another account")]
    ForeignAccount,

    /// The connected process has a lower integrity level than the verifier.
    #[error("Windows peer integrity is too low")]
    LowerIntegrity,
}

/// Verifies named-pipe peers against the account and integrity of this process.
pub struct WindowsAccountVerifier {
    expected: TokenIdentity,
}

impl WindowsAccountVerifier {
    /// Captures the current process account and integrity level.
    ///
    /// # Errors
    ///
    /// Returns [`WindowsSecurityError::IdentityUnavailable`] when the current process
    /// token cannot be inspected.
    pub fn current() -> Result<Self, WindowsSecurityError> {
        Ok(Self {
            expected: current_process_identity()?,
        })
    }

    /// Verifies the client connected to a server-side named-pipe instance.
    ///
    /// # Errors
    ///
    /// Returns [`WindowsSecurityError::ForeignAccount`] for another account,
    /// [`WindowsSecurityError::LowerIntegrity`] for a lower-integrity process, and
    /// [`WindowsSecurityError::IdentityUnavailable`] when Windows cannot establish
    /// the client identity.
    pub fn verify_client(&self, connection: &NamedPipeServer) -> Result<(), WindowsSecurityError> {
        let mut process_id = 0_u32;
        let handle = connection.as_raw_handle().cast::<c_void>();
        // SAFETY: `handle` is borrowed from a live connected named-pipe server and
        // `process_id` points to initialized writable storage for the duration of the
        // call.
        if unsafe { GetNamedPipeClientProcessId(handle, &mut process_id) } == 0 {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        self.verify_process(process_id)
    }

    /// Verifies the server behind a client-side named-pipe connection.
    ///
    /// # Errors
    ///
    /// Returns [`WindowsSecurityError::ForeignAccount`] for another account,
    /// [`WindowsSecurityError::LowerIntegrity`] for a lower-integrity process, and
    /// [`WindowsSecurityError::IdentityUnavailable`] when Windows cannot establish
    /// the server identity.
    pub fn verify_server(&self, connection: &NamedPipeClient) -> Result<(), WindowsSecurityError> {
        let mut process_id = 0_u32;
        let handle = connection.as_raw_handle().cast::<c_void>();
        // SAFETY: `handle` is borrowed from a live named-pipe client and `process_id`
        // points to initialized writable storage for the duration of the call.
        if unsafe { GetNamedPipeServerProcessId(handle, &mut process_id) } == 0 {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        self.verify_process(process_id)
    }

    fn verify_process(&self, process_id: u32) -> Result<(), WindowsSecurityError> {
        if process_id == 0 {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        let actual = process_identity(process_id)?;
        if !self.expected.sid.equals(&actual.sid) {
            return Err(WindowsSecurityError::ForeignAccount);
        }
        if actual.integrity_level < self.expected.integrity_level {
            return Err(WindowsSecurityError::LowerIntegrity);
        }
        Ok(())
    }
}

impl core::fmt::Debug for WindowsAccountVerifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("WindowsAccountVerifier")
            .finish_non_exhaustive()
    }
}

/// Creates one named-pipe server instance with an explicit owner-only DACL.
///
/// The security descriptor is copied by Windows during creation and is released
/// before this function returns. The created descriptor is read back from the pipe
/// handle and rejected unless its owner and sole allow ACE are the current account.
///
/// # Errors
///
/// Returns an operating-system error when the current process identity cannot be
/// inspected, the descriptor cannot be constructed, the pipe cannot be created, or
/// Windows does not apply the expected owner-only descriptor.
pub fn create_owner_restricted_named_pipe(
    options: &ServerOptions,
    name: &str,
) -> io::Result<NamedPipeServer> {
    let (identity, descriptor) = owner_only_security(false)?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: `attributes` and its self-relative descriptor remain alive and
    // unchanged for the complete call. Windows copies the descriptor when it creates
    // the pipe, and the returned Tokio object owns the resulting handle.
    let server = unsafe {
        options.create_with_security_attributes_raw(
            name,
            std::ptr::from_mut(&mut attributes).cast::<c_void>(),
        )
    }?;
    verify_owner_only_handle(server.as_raw_handle().cast::<c_void>(), &identity.sid, 0)?;
    Ok(server)
}

/// Creates or verifies one directory with an explicit current-account-only DACL.
///
/// # Errors
///
/// Returns an operating-system error when the path is invalid, another object owns
/// it, it is a reparse point, or its owner/DACL differs from the required descriptor.
pub fn ensure_owner_restricted_directory(path: &Path) -> io::Result<()> {
    let encoded = wide_path(path)?;
    let (identity, descriptor) = owner_only_security(true)?;
    let attributes = security_attributes(&descriptor)?;
    // SAFETY: `encoded` is NUL-terminated, `attributes` references a live
    // self-relative descriptor, and Windows copies that descriptor on creation.
    if unsafe { CreateDirectoryW(encoded.as_ptr(), &attributes) } == 0 {
        // SAFETY: the immediately preceding Win32 call failed on this thread.
        let error = unsafe { GetLastError() };
        if error != ERROR_ALREADY_EXISTS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(error).unwrap_or(i32::MAX),
            ));
        }
    }
    let handle = open_path_handle(path, GENERIC_READ, true)?;
    verify_directory_handle(&handle)?;
    verify_owner_only_handle(
        handle.as_raw_handle().cast::<c_void>(),
        &identity.sid,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    )
}

/// Opens one owner-only ordinary file for reading and writing, creating it empty
/// when absent.
///
/// # Errors
///
/// Returns an operating-system error for unsafe metadata or an unavailable path.
pub fn open_or_create_owner_restricted_file(path: &Path) -> io::Result<File> {
    verify_owner_restricted_directory_path(
        path.parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
    )?;
    let encoded = wide_path(path)?;
    let (identity, descriptor) = owner_only_security(false)?;
    let attributes = security_attributes(&descriptor)?;
    // SAFETY: every pointer references live initialized storage, the path is
    // NUL-terminated, and the returned handle is adopted exactly once below.
    let raw = unsafe {
        CreateFileW(
            encoded.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let handle = if raw != INVALID_HANDLE_VALUE {
        // SAFETY: `raw` is a newly owned valid handle returned by `CreateFileW`.
        unsafe { OwnedHandle::from_raw_handle(raw) }
    } else {
        // SAFETY: the immediately preceding `CreateFileW` call failed on this thread.
        let error = unsafe { GetLastError() };
        if error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(error).unwrap_or(i32::MAX),
            ));
        }
        open_mutable_file_handle(path)?
    };
    verify_file_handle(&handle)?;
    verify_owner_only_handle(handle.as_raw_handle().cast::<c_void>(), &identity.sid, 0)?;
    Ok(File::from(handle))
}

/// Creates one owner-only ordinary file or verifies an existing exact value.
///
/// The file is created with its explicit DACL before any bytes are written. Existing
/// content is never overwritten.
///
/// # Errors
///
/// Returns an operating-system error for unsafe metadata, conflicting bytes, or an
/// unavailable path.
pub fn create_or_verify_owner_restricted_file(path: &Path, expected: &[u8]) -> io::Result<()> {
    if expected.is_empty() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    verify_owner_restricted_directory_path(
        path.parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
    )?;
    let encoded = wide_path(path)?;
    let (identity, descriptor) = owner_only_security(false)?;
    let attributes = security_attributes(&descriptor)?;
    // SAFETY: every pointer references live initialized storage, the path is
    // NUL-terminated, and the returned handle is adopted exactly once below.
    let raw = unsafe {
        CreateFileW(
            encoded.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw != INVALID_HANDLE_VALUE {
        // SAFETY: `raw` is a newly owned valid handle returned by `CreateFileW`.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        verify_file_handle(&handle)?;
        verify_owner_only_handle(handle.as_raw_handle().cast::<c_void>(), &identity.sid, 0)?;
        let mut file = File::from(handle);
        if file.write_all(expected).is_err() || file.sync_all().is_err() {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(io::Error::other("owner-restricted file write failed"));
        }
        return Ok(());
    }

    // SAFETY: the immediately preceding `CreateFileW` call failed on this thread.
    let error = unsafe { GetLastError() };
    if error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(error).unwrap_or(i32::MAX),
        ));
    }
    let mut file = open_owner_restricted_file(path)?;
    let maximum = expected
        .len()
        .checked_add(1)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut actual = Vec::with_capacity(maximum);
    std::io::Read::by_ref(&mut file)
        .take(maximum as u64)
        .read_to_end(&mut actual)?;
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::AlreadyExists))
    }
}

/// Opens an owner-only ordinary file without following its final reparse point.
///
/// # Errors
///
/// Returns an operating-system error when the file is absent, linked, not owned by
/// this account, or has any additional allow ACE.
pub fn open_owner_restricted_file(path: &Path) -> io::Result<File> {
    open_owner_restricted_file_with_sharing(
        path,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
}

/// Opens an owner-only file while excluding handles requesting write or delete access.
///
/// The returned handle must remain open throughout the protected operation. Existing
/// writable handles prevent acquisition. This does not exclude writes through a
/// previously created writable memory mapping or protect other files. The file and
/// its parent may inherit their sole current-account allow ACE.
///
/// # Errors
///
/// Returns an operating-system error when the file is unsafe, unavailable, or an
/// existing handle conflicts with the requested sharing mode.
pub fn open_owner_restricted_file_excluding_writers(path: &Path) -> io::Result<File> {
    open_owner_restricted_file_with_sharing(path, FILE_SHARE_READ, true)
}

/// Opens an existing owner-only directory while excluding its rename or deletion.
///
/// The returned handle must remain open throughout the protected operation. This
/// does not prevent changes to directory entries or replacement of an ancestor.
///
/// # Errors
///
/// Returns an operating-system error when the directory is unsafe, unavailable,
/// or has an existing conflicting handle.
pub fn open_owner_restricted_directory_excluding_rename(path: &Path) -> io::Result<File> {
    let identity = current_process_identity().map_err(security_io_error)?;
    let handle = open_path_handle(path, GENERIC_READ, true)?;
    verify_directory_handle(&handle)?;
    verify_owner_only_handle_with_inheritance(
        handle.as_raw_handle().cast::<c_void>(),
        &identity.sid,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        true,
    )?;
    Ok(File::from(handle))
}

fn open_owner_restricted_file_with_sharing(
    path: &Path,
    share: u32,
    allow_inherited: bool,
) -> io::Result<File> {
    verify_owner_restricted_directory_path_with_inheritance(
        path.parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
        allow_inherited,
    )?;
    let identity = current_process_identity().map_err(security_io_error)?;
    let handle = open_path_handle_with_sharing(path, GENERIC_READ, false, share)?;
    verify_file_handle(&handle)?;
    verify_owner_only_handle_with_inheritance(
        handle.as_raw_handle().cast::<c_void>(),
        &identity.sid,
        0,
        allow_inherited,
    )?;
    Ok(File::from(handle))
}

/// Atomically replaces one owner-restricted file with another in the same directory.
///
/// Both source and destination must already be exact owner-restricted ordinary files.
/// The replacement preserves the source file's verified descriptor and is flushed
/// through the Windows move operation before returning.
///
/// # Errors
///
/// Returns an operating-system error when either path is unsafe, their parents differ,
/// the atomic replacement fails, or the resulting destination is not owner-restricted.
pub fn replace_owner_restricted_file(source: &Path, destination: &Path) -> io::Result<()> {
    let source_parent = source
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let destination_parent = destination
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if source_parent != destination_parent {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    drop(open_owner_restricted_file(source)?);
    drop(open_owner_restricted_file(destination)?);
    let encoded_source = wide_path(source)?;
    let encoded_destination = wide_path(destination)?;
    // SAFETY: both paths are live NUL-terminated buffers for verified ordinary files
    // in one owner-restricted directory, and Windows consumes them during this call.
    if unsafe {
        MoveFileExW(
            encoded_source.as_ptr(),
            encoded_destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    drop(open_owner_restricted_file(destination)?);
    Ok(())
}

fn verify_owner_restricted_directory_path(path: &Path) -> io::Result<()> {
    verify_owner_restricted_directory_path_with_inheritance(path, false)
}

fn verify_owner_restricted_directory_path_with_inheritance(
    path: &Path,
    allow_inherited: bool,
) -> io::Result<()> {
    let identity = current_process_identity().map_err(security_io_error)?;
    let handle = open_path_handle(path, GENERIC_READ, true)?;
    verify_directory_handle(&handle)?;
    verify_owner_only_handle_with_inheritance(
        handle.as_raw_handle().cast::<c_void>(),
        &identity.sid,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        allow_inherited,
    )
}

fn owner_only_security(inheritable: bool) -> io::Result<(TokenIdentity, OwnedSecurityDescriptor)> {
    let identity = current_process_identity().map_err(security_io_error)?;
    let sid = identity.sid.to_string().map_err(security_io_error)?;
    let inheritance = if inheritable { "OICI" } else { "" };
    let descriptor = OwnedSecurityDescriptor::from_sddl(&format!(
        "O:{sid}G:{sid}D:P(A;{inheritance};GA;;;{sid})"
    ))?;
    Ok((identity, descriptor))
}

fn security_attributes(descriptor: &OwnedSecurityDescriptor) -> io::Result<SECURITY_ATTRIBUTES> {
    Ok(SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    })
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut encoded = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if encoded.is_empty() || encoded.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    encoded.push(0);
    Ok(encoded)
}

fn open_path_handle(path: &Path, access: u32, directory: bool) -> io::Result<OwnedHandle> {
    let share = if directory {
        FILE_SHARE_READ
    } else {
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    };
    open_path_handle_with_sharing(path, access, directory, share)
}

fn open_path_handle_with_sharing(
    path: &Path,
    access: u32,
    directory: bool,
    share: u32,
) -> io::Result<OwnedHandle> {
    let encoded = wide_path(path)?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
    // SAFETY: `encoded` is live and NUL-terminated, no security-attribute pointer is
    // supplied, and the returned owned handle is adopted exactly once.
    let raw = unsafe {
        CreateFileW(
            encoded.as_ptr(),
            access,
            share,
            null_mut(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly owned valid handle returned by `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn open_mutable_file_handle(path: &Path) -> io::Result<OwnedHandle> {
    let encoded = wide_path(path)?;
    // SAFETY: `encoded` is live and NUL-terminated, no security-attribute pointer is
    // supplied, and the returned owned handle is adopted exactly once.
    let raw = unsafe {
        CreateFileW(
            encoded.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly owned valid handle returned by `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn verify_file_handle(handle: &OwnedHandle) -> io::Result<()> {
    let information = file_information(handle)?;
    if information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || information.nNumberOfLinks != 1
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

fn verify_directory_handle(handle: &OwnedHandle) -> io::Result<()> {
    let information = file_information(handle)?;
    if information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

fn file_information(handle: &OwnedHandle) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `information` is writable storage of the exact
    // structure expected by `GetFileInformationByHandle`.
    if unsafe {
        GetFileInformationByHandle(handle.as_raw_handle().cast::<c_void>(), &mut information)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
}

fn current_process_identity() -> Result<TokenIdentity, WindowsSecurityError> {
    let mut token = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid in this process and
    // `token` points to writable storage that receives one owned token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    TokenHandle(token).identity()
}

fn process_identity(process_id: u32) -> Result<TokenIdentity, WindowsSecurityError> {
    // SAFETY: `process_id` came from the kernel for a connected pipe. The requested
    // access is query-only and no handle is inherited.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    let process = ProcessHandle(process);
    let mut token = null_mut();
    // SAFETY: `process.0` is a live process handle and `token` points to writable
    // storage that receives one owned token handle.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    TokenHandle(token).identity()
}

struct TokenIdentity {
    sid: OwnedSid,
    integrity_level: u32,
}

struct OwnedSid {
    storage: Box<[usize]>,
    byte_len: usize,
}

impl OwnedSid {
    fn copy_from(sid: PSID) -> Result<Self, WindowsSecurityError> {
        if sid.is_null() {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        // SAFETY: `sid` came from a token-information buffer or a Windows conversion
        // API and remains alive for this call.
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        // SAFETY: validity was established immediately above.
        let byte_len = usize::try_from(unsafe { GetLengthSid(sid) })
            .map_err(|_| WindowsSecurityError::IdentityUnavailable)?;
        if byte_len == 0 {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        let word_len = byte_len.div_ceil(size_of::<usize>());
        let mut storage = vec![0_usize; word_len].into_boxed_slice();
        // SAFETY: both pointers are valid for `byte_len` bytes, do not overlap, and
        // the aligned destination allocation is at least that large.
        unsafe {
            std::ptr::copy_nonoverlapping(
                sid.cast::<u8>(),
                storage.as_mut_ptr().cast::<u8>(),
                byte_len,
            );
        }
        Ok(Self { storage, byte_len })
    }

    fn as_ptr(&self) -> PSID {
        self.storage.as_ptr().cast_mut().cast::<c_void>()
    }

    fn equals(&self, other: &Self) -> bool {
        // SAFETY: both pointers reference aligned, validated SID copies that remain
        // alive for this call.
        unsafe { EqualSid(self.as_ptr(), other.as_ptr()) != 0 }
    }

    fn to_string(&self) -> Result<String, WindowsSecurityError> {
        let mut value = null_mut();
        // SAFETY: `self.as_ptr()` is a live validated SID and `value` points to
        // writable storage for the LocalAlloc-owned UTF-16 result.
        if unsafe { ConvertSidToStringSidW(self.as_ptr(), &mut value) } == 0 || value.is_null() {
            return Err(WindowsSecurityError::IdentityUnavailable);
        }
        let value = LocalWideString(value);
        let mut length = 0_usize;
        // SAFETY: the conversion API returns a NUL-terminated UTF-16 string.
        unsafe {
            while *value.0.add(length) != 0 {
                length = length
                    .checked_add(1)
                    .ok_or(WindowsSecurityError::IdentityUnavailable)?;
            }
        }
        // SAFETY: `length` was found by scanning the live NUL-terminated allocation.
        let units = unsafe { std::slice::from_raw_parts(value.0, length) };
        String::from_utf16(units).map_err(|_| WindowsSecurityError::IdentityUnavailable)
    }
}

impl core::fmt::Debug for OwnedSid {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OwnedSid")
            .field("byte_len", &self.byte_len)
            .finish_non_exhaustive()
    }
}

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper exclusively owns the non-null process handle returned
        // by `OpenProcess`.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct TokenHandle(HANDLE);

impl TokenHandle {
    fn identity(&self) -> Result<TokenIdentity, WindowsSecurityError> {
        let user = token_information(self.0, TokenUser)?;
        // SAFETY: `token_information` returns an aligned buffer containing a
        // `TOKEN_USER` for the requested class.
        let user_sid = unsafe { (*(user.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let sid = OwnedSid::copy_from(user_sid)?;

        let integrity = token_information(self.0, TokenIntegrityLevel)?;
        // SAFETY: the requested token class returned an aligned
        // `TOKEN_MANDATORY_LABEL` buffer.
        let integrity_sid = unsafe {
            (*(integrity.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()))
                .Label
                .Sid
        };
        let integrity_level = integrity_rid(integrity_sid)?;
        Ok(TokenIdentity {
            sid,
            integrity_level,
        })
    }
}

impl Drop for TokenHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper exclusively owns the non-null token handle returned by
        // `OpenProcessToken`.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn token_information(token: HANDLE, class: i32) -> Result<Box<[usize]>, WindowsSecurityError> {
    let mut byte_len = 0_u32;
    // SAFETY: a null output buffer with length zero is the documented size probe;
    // `byte_len` points to writable storage.
    let probe = unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut byte_len) };
    if probe != 0
        || byte_len == 0
        || io::Error::last_os_error().raw_os_error()
            != i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok()
    {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    let bytes = usize::try_from(byte_len).map_err(|_| WindowsSecurityError::IdentityUnavailable)?;
    let mut buffer = vec![0_usize; bytes.div_ceil(size_of::<usize>())].into_boxed_slice();
    // SAFETY: the aligned output allocation has at least `byte_len` bytes and remains
    // exclusively borrowed for the call.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast::<c_void>(),
            byte_len,
            &mut byte_len,
        )
    } == 0
    {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    Ok(buffer)
}

fn integrity_rid(sid: PSID) -> Result<u32, WindowsSecurityError> {
    if sid.is_null() {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    // SAFETY: the SID comes from a live token-information buffer.
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    // SAFETY: validity was established immediately above.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    if count_ptr.is_null() {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    // SAFETY: Windows returned a pointer into the validated live SID.
    let count = unsafe { *count_ptr };
    if count == 0 {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    // SAFETY: `count - 1` is an in-range sub-authority index for the validated SID.
    let rid = unsafe { GetSidSubAuthority(sid, u32::from(count - 1)) };
    if rid.is_null() {
        return Err(WindowsSecurityError::IdentityUnavailable);
    }
    // SAFETY: Windows returned a pointer to the requested in-range sub-authority.
    Ok(unsafe { *rid })
}

struct OwnedSecurityDescriptor(*mut c_void);

impl OwnedSecurityDescriptor {
    fn from_sddl(value: &str) -> io::Result<Self> {
        let mut encoded: Vec<u16> = value.encode_utf16().collect();
        encoded.push(0);
        let mut descriptor = null_mut();
        // SAFETY: `encoded` is a live NUL-terminated UTF-16 string and `descriptor`
        // points to writable storage for the LocalAlloc-owned result.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
            || descriptor.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: this wrapper exclusively owns the LocalAlloc allocation returned by
        // the security-descriptor conversion API.
        unsafe {
            let _ = LocalFree(self.0);
        }
    }
}

struct LocalWideString(*mut u16);

impl Drop for LocalWideString {
    fn drop(&mut self) {
        // SAFETY: this wrapper exclusively owns the LocalAlloc allocation returned by
        // `ConvertSidToStringSidW`.
        unsafe {
            let _ = LocalFree(self.0.cast::<c_void>());
        }
    }
}

fn verify_owner_only_handle(
    handle: HANDLE,
    expected: &OwnedSid,
    expected_ace_flags: u32,
) -> io::Result<()> {
    verify_owner_only_handle_with_inheritance(handle, expected, expected_ace_flags, false)
}

fn verify_owner_only_handle_with_inheritance(
    handle: HANDLE,
    expected: &OwnedSid,
    expected_ace_flags: u32,
    allow_inherited: bool,
) -> io::Result<()> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: `handle` is borrowed from a live named pipe; every requested output
    // pointer references writable storage and the returned descriptor is released by
    // the RAII wrapper below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        if !descriptor.is_null() {
            drop(OwnedSecurityDescriptor(descriptor));
        }
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    if descriptor.is_null() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let _descriptor = OwnedSecurityDescriptor(descriptor);
    if owner.is_null() || dacl.is_null() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    // SAFETY: `owner` points inside the live descriptor returned by `GetSecurityInfo`
    // and `expected` is a validated SID.
    if unsafe { EqualSid(owner, expected.as_ptr()) } == 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }

    let mut information = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` points inside the live descriptor and `information` is writable
    // storage of the exact type and size requested.
    if unsafe {
        GetAclInformation(
            dacl,
            std::ptr::from_mut(&mut information).cast::<c_void>(),
            u32::try_from(size_of_val(&information))
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
            AclSizeInformation,
        )
    } == 0
        || information.AceCount != 1
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }

    let mut ace = null_mut();
    // SAFETY: the ACL reports exactly one ACE, index zero is in range, and `ace`
    // points to writable storage for the borrowed ACE pointer.
    if unsafe { GetAce(dacl, 0, &mut ace) } == 0 || ace.is_null() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    // SAFETY: `ace` points to the first complete ACE in the live ACL.
    let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
    let ace_flags = u32::from(allowed.Header.AceFlags);
    let ace_flags = if allow_inherited {
        ace_flags & !INHERITED_ACE
    } else {
        ace_flags
    };
    if u32::from(allowed.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE
        || ace_flags != expected_ace_flags
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let ace_sid = std::ptr::addr_of!(allowed.SidStart)
        .cast_mut()
        .cast::<c_void>();
    // SAFETY: `SidStart` begins the variable-length SID contained in this complete
    // access-allowed ACE, and `expected` is a validated SID.
    if unsafe { EqualSid(ace_sid, expected.as_ptr()) } == 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

fn security_io_error(_error: WindowsSecurityError) -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::ptr::null_mut;

    use super::{
        CONTAINER_INHERIT_ACE, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        OBJECT_INHERIT_ACE, OwnedSecurityDescriptor, WindowsAccountVerifier,
        create_or_verify_owner_restricted_file, create_owner_restricted_named_pipe,
        current_process_identity, ensure_owner_restricted_directory,
        open_or_create_owner_restricted_file, open_owner_restricted_directory_excluding_rename,
        open_owner_restricted_file, open_owner_restricted_file_excluding_writers, open_path_handle,
        replace_owner_restricted_file, security_attributes, verify_owner_only_handle, wide_path,
    };

    fn endpoint(name: &str) -> String {
        format!(
            r"\\.\pipe\konclave-windows-security-test-{}-{name}",
            std::process::id()
        )
    }

    #[tokio::test]
    async fn owner_only_pipe_accepts_and_verifies_the_current_account() {
        let name = endpoint("same-account");
        let server = create_owner_restricted_named_pipe(
            tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(true),
            &name,
        )
        .unwrap();
        let client = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&name)
            .unwrap();
        server.connect().await.unwrap();

        let verifier = WindowsAccountVerifier::current().unwrap();
        verifier.verify_client(&server).unwrap();
        verifier.verify_server(&client).unwrap();
    }

    #[tokio::test]
    async fn created_pipe_retains_the_exact_owner_only_descriptor() {
        let name = endpoint("descriptor");
        let server = create_owner_restricted_named_pipe(
            tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(true),
            &name,
        )
        .unwrap();
        let verifier = WindowsAccountVerifier::current().unwrap();
        verify_owner_only_handle(
            server.as_raw_handle().cast::<c_void>(),
            &verifier.expected.sid,
            0,
        )
        .unwrap();
    }

    #[test]
    fn owner_restricted_directories_and_files_are_exact() {
        use std::io::Read as _;

        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("private");
        ensure_owner_restricted_directory(&directory).unwrap();
        let file = directory.join("record");
        create_or_verify_owner_restricted_file(&file, b"exact").unwrap();
        create_or_verify_owner_restricted_file(&file, b"exact").unwrap();
        assert!(create_or_verify_owner_restricted_file(&file, b"different").is_err());
        let mutable = directory.join("mutable");
        let mutable_writer = open_or_create_owner_restricted_file(&mutable).unwrap();
        open_or_create_owner_restricted_file(&mutable).unwrap();
        open_owner_restricted_file(&mutable).unwrap();
        drop(mutable_writer);
        let mut value = Vec::new();
        open_owner_restricted_file(&file)
            .unwrap()
            .read_to_end(&mut value)
            .unwrap();
        assert_eq!(value, b"exact");

        let linked = directory.join("linked");
        std::fs::hard_link(&mutable, &linked).unwrap();
        assert!(open_or_create_owner_restricted_file(&mutable).is_err());

        let replacement = directory.join("replacement");
        create_or_verify_owner_restricted_file(&replacement, b"replacement").unwrap();
        replace_owner_restricted_file(&replacement, &file).unwrap();
        let mut replaced = Vec::new();
        open_owner_restricted_file(&file)
            .unwrap()
            .read_to_end(&mut replaced)
            .unwrap();
        assert_eq!(replaced, b"replacement");
        assert!(!replacement.exists());
    }

    #[test]
    fn owner_restricted_read_guard_excludes_existing_and_new_writers() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("private");
        ensure_owner_restricted_directory(&directory).unwrap();
        let path = directory.join("record");
        create_or_verify_owner_restricted_file(&path, b"unchanged").unwrap();

        let writer = open_or_create_owner_restricted_file(&path).unwrap();
        assert!(open_owner_restricted_file_excluding_writers(&path).is_err());
        drop(writer);

        let guard = open_owner_restricted_file_excluding_writers(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"unchanged");
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        assert!(std::fs::remove_file(&path).is_err());
        drop(guard);

        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), b"unchanged");
    }

    #[test]
    fn owner_restricted_directory_guard_excludes_rename() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("private");
        let renamed = root.path().join("renamed");
        ensure_owner_restricted_directory(&directory).unwrap();
        let guard = open_owner_restricted_directory_excluding_rename(&directory).unwrap();
        assert!(std::fs::rename(&directory, &renamed).is_err());
        let child = directory.join("child");
        create_or_verify_owner_restricted_file(&child, b"unchanged").unwrap();
        assert_eq!(std::fs::read(&child).unwrap(), b"unchanged");
        drop(guard);
        std::fs::rename(&directory, &renamed).unwrap();
        assert_eq!(std::fs::read(renamed.join("child")).unwrap(), b"unchanged");
    }

    #[test]
    fn owner_restricted_read_guard_accepts_inherited_profile_acl() {
        let root = tempfile::tempdir().unwrap();
        let profiles = root.path().join("profiles");
        ensure_owner_restricted_directory(&profiles).unwrap();
        let profile = profiles.join("profile");
        let path = profile.join("profile.lock");
        let identity = current_process_identity().unwrap();
        let sid = identity.sid.to_string().unwrap();
        let descriptor = OwnedSecurityDescriptor::from_sddl(&format!("O:{sid}")).unwrap();
        let attributes = security_attributes(&descriptor).unwrap();
        let profile_name = wide_path(&profile).unwrap();
        // SAFETY: the name and owner descriptor remain live through the call.
        assert_ne!(
            unsafe { CreateDirectoryW(profile_name.as_ptr(), &attributes) },
            0
        );
        let file_name = wide_path(&path).unwrap();
        // SAFETY: the name and owner descriptor remain live through the call.
        let raw = unsafe {
            CreateFileW(
                file_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: the successful call returned a new, exclusively owned handle.
        drop(unsafe { OwnedHandle::from_raw_handle(raw) });

        let guard = open_owner_restricted_file_excluding_writers(&path).unwrap();
        let directory = open_path_handle(&profile, GENERIC_READ, true).unwrap();
        assert!(
            verify_owner_only_handle(
                directory.as_raw_handle().cast(),
                &identity.sid,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            )
            .is_err()
        );
        assert!(verify_owner_only_handle(guard.as_raw_handle().cast(), &identity.sid, 0).is_err());
        drop(directory);
        let profile_guard = open_owner_restricted_directory_excluding_rename(&profile).unwrap();
        assert!(std::fs::rename(&profile, profiles.join("other")).is_err());
        drop(profile_guard);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        drop(guard);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        std::fs::hard_link(&path, profile.join("linked.lock")).unwrap();
        assert!(open_owner_restricted_file_excluding_writers(&path).is_err());
    }
}
