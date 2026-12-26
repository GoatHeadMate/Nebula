//! Re-entrant thread-local scratch buffers preventing nested `RefCell` borrow panics.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};

const MAX_STACK_DEPTH: usize = 8;
const MAX_CACHED_CAPACITY: usize = 128 * 1024;

thread_local! {
    static SCRATCH_STACK: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// RAII handle wrapping a re-entrant thread-local scratch buffer.
///
/// The thread-local `RefCell` is borrowed only during checkout and drop, never
/// across caller closures or nested `poll_read` / `poll_write` calls.
pub struct ScratchGuard {
    buf: Option<Vec<u8>>,
    len: usize,
}

impl Deref for ScratchGuard {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.buf.as_deref().expect("scratch buffer present")[..self.len]
    }
}

impl DerefMut for ScratchGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        let len = self.len;
        &mut self.buf.as_deref_mut().expect("scratch buffer present")[..len]
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else {
            return;
        };
        if buf.capacity() > MAX_CACHED_CAPACITY {
            return;
        }
        let _ = SCRATCH_STACK.try_with(|cell| {
            if let Ok(mut stack) = cell.try_borrow_mut()
                && stack.len() < MAX_STACK_DEPTH
            {
                stack.push(buf);
            }
        });
    }
}

/// Checks out a re-entrant scratch buffer of length `size` bytes.
///
/// Nested calls on the same thread (such as Shadowsocks-over-Shadowsocks or
/// VMess-over-VMess proxy chains) each receive their own independent buffer
/// without panicking on `RefCell` re-entry.
#[inline]
pub fn checkout_scratch(size: usize) -> ScratchGuard {
    let popped = SCRATCH_STACK
        .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut s| s.pop()))
        .ok()
        .flatten();

    let buf = match popped {
        Some(mut b) => {
            if b.len() < size {
                b.resize(size, 0);
            }
            b
        }
        None => vec![0u8; size],
    };
    ScratchGuard {
        buf: Some(buf),
        len: size,
    }
}
