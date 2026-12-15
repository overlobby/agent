//! Memory that is reserved up front and only backed once it is written to.

use std::io;
use std::ptr::NonNull;

/// A private, zeroed mapping. Unlike a `Vec`, untouched pages are certain to
/// take no memory, and written ones can be handed back while the mapping
/// stays in place.
pub struct Reserved {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the mapping is plain memory that no thread has a special claim to.
unsafe impl Send for Reserved {}

impl Reserved {
    pub fn new(len: usize) -> io::Result<Self> {
        // SAFETY: a fresh anonymous mapping; the result is checked.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // Neighbouring mappings merge, and one huge page would back 2 MiB at
        // the first byte written. Kernels without huge pages refuse this.
        // SAFETY: the range was mapped above.
        unsafe { libc::madvise(p, len, libc::MADV_NOHUGEPAGE) };
        let ptr = NonNull::new(p.cast()).ok_or(io::ErrorKind::OutOfMemory)?;
        Ok(Self { ptr, len })
    }

    /// The whole mapping.
    ///
    /// # Safety
    /// Call it once per mapping, and drop the slice before `self`.
    pub unsafe fn slice(&mut self) -> &'static mut [u8] {
        // SAFETY: the mapping is `len` readable, writable, initialised bytes;
        // the caller keeps it unique and within the mapping's lifetime.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Gives the memory from offset `keep` on back to the system. It reads as
    /// zero afterwards, so nothing there may still be needed.
    pub fn release_from(&mut self, keep: usize) {
        // SAFETY: no memory is involved.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        // 64 KiB is the largest page Linux supports.
        let keep = keep.next_multiple_of(usize::try_from(page).unwrap_or(65_536));
        if keep < self.len {
            // SAFETY: the range lies inside the mapping, and starts on a page
            // boundary.
            unsafe {
                libc::madvise(
                    self.ptr.as_ptr().add(keep).cast(),
                    self.len - keep,
                    libc::MADV_DONTNEED,
                )
            };
        }
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        // SAFETY: mapped in `new` with this length and unmapped only here.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn released_memory_reads_as_zero_and_the_kept_part_stays() {
        let mut r = Reserved::new(512 * 1024).unwrap();
        // SAFETY: the only slice of this mapping, dropped before it.
        let s = unsafe { r.slice() };
        assert!(s.iter().all(|b| *b == 0));
        s.fill(7);
        r.release_from(65_536);
        // SAFETY: the earlier slice is no longer used.
        let s = unsafe { r.slice() };
        assert!(s[..65_536].iter().all(|b| *b == 7));
        assert!(s[65_536..].iter().all(|b| *b == 0));
    }
}
