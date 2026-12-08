//! Install the open staging file under a single name relative to the locked directory.
use cap_std::fs::{Dir, File};
use std::{
    ffi::OsStr,
    io,
    mem::{offset_of, size_of},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
    },
    Win32::{Foundation::RtlNtStatusToDosError, System::IO::IO_STATUS_BLOCK},
};

pub(super) fn install(dir: &Dir, file: &File, name: &OsStr) -> io::Result<()> {
    let name: Vec<u16> = name.encode_wide().collect();
    let offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let name_bytes = std::mem::size_of_val(name.as_slice());
    let size = (offset + name_bytes).max(size_of::<FILE_RENAME_INFORMATION>());
    let length = u32::try_from(size).map_err(io::Error::other)?;
    // The aligned, zeroed variable-length record leaves ReplaceIfExists false.
    let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let mut iosb = IO_STATUS_BLOCK::default();
    // Both handles and the full UTF-16 buffer remain live through this synchronous call.
    let status = unsafe {
        (*info).RootDirectory = dir.as_raw_handle();
        (*info).FileNameLength = name_bytes as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(offset).cast(),
            name.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut iosb,
            info.cast(),
            length,
            FileRenameInformation,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    Ok(())
}

/// Best-effort cleanup of this particular staging file when the operation fails.
pub(super) fn discard(file: &File) {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // The borrowed handle and fixed-size disposition record are live throughout the call.
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
    }
}
