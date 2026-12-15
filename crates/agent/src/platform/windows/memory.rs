//! Memory that is reserved up front and only backed once it is written to.

use std::io;
use std::ptr::NonNull;

use windows_sys::Win32::System::Memory::{
    DiscardVirtualMemory, VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_READWRITE,
};

/// Allocation granularity, a multiple of every page size Windows uses.
const GRANULARITY: usize = 65_536;

/// A private, zeroed allocation. Untouched pages take no physical memory,
/// though Windows counts them towards the system's commit limit.
pub struct Reserved {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the allocation is plain memory that no thread has a special claim
// to.
unsafe impl Send for Reserved {}

impl Reserved {
    pub fn new(len: usize) -> io::Result<Self> {
        // SAFETY: a fresh allocation; the result is checked.
        let p = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                len,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        let ptr = NonNull::new(p.cast()).ok_or_else(io::Error::last_os_error)?;
        Ok(Self { ptr, len })
    }

    /// The whole allocation.
    ///
    /// # Safety
    /// Call it once per allocation, and drop the slice before `self`.
    pub unsafe fn slice(&mut self) -> &'static mut [u8] {
        // SAFETY: the allocation is `len` readable, writable, initialised
        // bytes; the caller keeps it unique and within its lifetime.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Gives the memory from offset `keep` on back to the system. Nothing
    /// there may still be needed: its contents are lost.
    pub fn release_from(&mut self, keep: usize) {
        let keep = keep.next_multiple_of(GRANULARITY);
        // Whole pages only.
        let len = self.len.saturating_sub(keep) / GRANULARITY * GRANULARITY;
        if len > 0 {
            // SAFETY: the range lies inside the allocation and is page
            // aligned. It stays committed, so it can be written again.
            unsafe { DiscardVirtualMemory(self.ptr.as_ptr().add(keep).cast(), len) };
        }
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` and released only here.
        unsafe { VirtualFree(self.ptr.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn released_memory_can_be_used_again_and_the_kept_part_stays() {
        let mut r = Reserved::new(512 * 1024).unwrap();
        // SAFETY: the only slice of this allocation, dropped before it.
        let s = unsafe { r.slice() };
        assert!(s.iter().all(|b| *b == 0));
        s.fill(7);
        r.release_from(65_536);
        // SAFETY: the earlier slice is no longer used.
        let s = unsafe { r.slice() };
        assert!(s[..65_536].iter().all(|b| *b == 7));
        s[65_536..].fill(9);
        assert!(s[65_536..].iter().all(|b| *b == 9));
    }
}
