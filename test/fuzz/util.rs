// SPDX-License-Identifier: GPL-2.0-or-later
//! What the switch's model uses of QEMU's `util` crate: a log that is on, and keeps nothing

pub mod prelude {
    pub use crate::log::Log;
}

pub mod log {
    #[repr(u32)]
    pub enum Log {
        GuestError = 1,
    }

    pub struct LogGuard;

    impl LogGuard {
        pub fn new() -> Option<Self> {
            Some(Self)
        }
    }

    impl std::io::Write for LogGuard {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

pub mod bindings {
    #[allow(non_upper_case_globals)]
    pub static mut qemu_loglevel: u32 = 1;
}
