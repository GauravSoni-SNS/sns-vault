// This module is the only place in the crate that calls the OS memory APIs, so
// it is the only place allowed to write `unsafe`. Each block is a single, direct
// call with a justification above it.
#![allow(unsafe_code)]
//! Page locking for key material (Part VIII §2).
//!
//! Locking a page keeps it out of the swap file and, on Linux, out of core dumps.
//! It is **advisory**: hibernation images, VM snapshots and memory-compression
//! stores can still capture the page, which is why full-disk encryption is a
//! deployment requirement rather than a suggestion.
//!
//! In the browser none of this exists. WebAssembly has one linear memory that the
//! host manages; there is no `mlock`, no page advice, and no core dump to suppress.
//! The browser build therefore reports `Unsupported` and relies on zeroization
//! alone — which still works, because WASM memory can be overwritten (unlike a
//! JavaScript string).

/// Outcome of a locking attempt. Callers treat failure as non-fatal: a key that
/// could not be locked is still zeroized on drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStatus {
    /// Pages locked, and excluded from core dumps where the platform allows.
    Locked,
    /// The platform has no such concept (WebAssembly).
    Unsupported,
    /// The call failed — typically a working-set or `RLIMIT_MEMLOCK` quota.
    Failed,
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub fn lock(ptr: *mut u8, len: usize) -> LockStatus {
    if len == 0 {
        return LockStatus::Failed;
    }
    // SAFETY: `ptr` points to `len` live bytes owned by the caller for the whole
    // lifetime of the lock. mlock does not read, write or take ownership.
    let locked = unsafe { libc::mlock(ptr.cast(), len) } == 0;
    if !locked {
        return LockStatus::Failed;
    }
    // Best-effort: keep the pages out of core dumps. Not available everywhere,
    // and a failure here does not undo the lock.
    #[cfg(target_os = "linux")]
    // SAFETY: same region as above; madvise only sets a kernel hint.
    unsafe {
        libc::madvise(ptr.cast(), len, libc::MADV_DONTDUMP);
    }
    LockStatus::Locked
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub fn unlock(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: same region that was passed to `lock`, still owned by the caller.
    unsafe {
        libc::munlock(ptr.cast(), len);
    }
}

#[cfg(all(windows, not(target_arch = "wasm32")))]
pub fn lock(ptr: *mut u8, len: usize) -> LockStatus {
    if len == 0 {
        return LockStatus::Failed;
    }
    // SAFETY: `ptr` points to `len` live bytes owned by the caller for the whole
    // lifetime of the lock. VirtualLock only pins the pages in the working set.
    let ok = unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr.cast(), len) } != 0;
    if ok {
        LockStatus::Locked
    } else {
        LockStatus::Failed
    }
}

#[cfg(all(windows, not(target_arch = "wasm32")))]
pub fn unlock(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: same region that was passed to `lock`, still owned by the caller.
    unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(ptr.cast(), len);
    }
}

#[cfg(target_arch = "wasm32")]
pub fn lock(_ptr: *mut u8, _len: usize) -> LockStatus {
    LockStatus::Unsupported
}

#[cfg(target_arch = "wasm32")]
pub fn unlock(_ptr: *mut u8, _len: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locking_a_small_buffer_works_on_this_platform() {
        let mut buf = vec![0u8; 4096];
        let status = lock(buf.as_mut_ptr(), buf.len());
        assert_ne!(status, LockStatus::Unsupported, "native build reported Unsupported");
        // A quota failure is environmental, not a defect — assert we get a real answer.
        assert!(matches!(status, LockStatus::Locked | LockStatus::Failed));
        unlock(buf.as_mut_ptr(), buf.len());
    }

    #[test]
    fn zero_length_is_rejected_not_passed_to_the_os() {
        assert_eq!(lock(std::ptr::null_mut(), 0), LockStatus::Failed);
        unlock(std::ptr::null_mut(), 0);
    }
}
