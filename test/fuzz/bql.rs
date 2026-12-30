// SPDX-License-Identifier: GPL-2.0-or-later
//! What the switch's model uses of QEMU's `bql` crate, for one thread and no lock

pub mod prelude {
    pub use crate::{BqlCell, BqlRefCell};
}

pub struct BqlCell<T>(std::cell::Cell<T>);

impl<T: Copy> BqlCell<T> {
    pub const fn new(val: T) -> Self {
        Self(std::cell::Cell::new(val))
    }

    pub fn get(&self) -> T {
        self.0.get()
    }

    pub fn set(&self, val: T) {
        self.0.set(val);
    }
}

pub type BqlRefCell<T> = std::cell::RefCell<T>;
