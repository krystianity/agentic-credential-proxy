use std::fmt;

/// A credential. Neither `Debug` nor `Display` will print the contents, so a
/// secret cannot reach a log line through `{:?}` or an error context chain.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Secret(value)
    }

    /// The only way out. Call it at the point of use, never to store a copy.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Overwritten before the memory goes back to the allocator, so dropping the
/// credentials -- a YubiKey pulled out, a reload -- leaves no copy of them in
/// freed heap. Best effort: a value copied into a request's header buffers on
/// its way upstream is outside this type and is freed without the wipe.
impl Drop for Secret {
    fn drop(&mut self) {
        wipe(unsafe { self.0.as_mut_vec() });
    }
}

/// Zeroes a buffer in a way the optimiser may not drop as a dead store.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_prints_contents() {
        let s = Secret::new("hunter2".to_string());
        assert_eq!(format!("{s:?}"), "<redacted>");
        assert_eq!(format!("{s}"), "<redacted>");
        assert!(!format!("{s:?} {s}").contains("hunter2"));
    }

    #[test]
    fn wipe_zeroes_the_buffer() {
        let mut buf = b"hunter2".to_vec();
        wipe(&mut buf);
        assert_eq!(buf, [0u8; 7]);
    }
}
