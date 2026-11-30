#![cfg_attr(target_os = "none", no_std)]
//! Stage zero: logical capabilities, not hardware isolation.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u8);
impl Rights {
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const EXECUTE: Self = Self(4);
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits == 0 || bits & !7 != 0 || bits & 6 == 6 {
            None
        } else {
            Some(Self(bits))
        }
    }
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    slot: u16,
    generation: u32,
}
#[derive(Clone, Copy)]
struct Entry {
    generation: u32,
    rights: Option<Rights>,
    retired: bool,
}
pub struct Table<const N: usize> {
    entries: [Entry; N],
}
impl<const N: usize> Default for Table<N> {
    fn default() -> Self { Self::new() }
}
impl<const N: usize> Table<N> {
    pub const fn new() -> Self {
        Self { entries: [Entry { generation: 1, rights: None, retired: false }; N] }
    }
    pub fn mint(&mut self, slot: usize, rights: Rights) -> Option<Handle> {
        let index = u16::try_from(slot).ok()?;
        let e = self.entries.get_mut(slot)?;
        if e.retired || e.rights.is_some() { return None; }
        e.rights = Some(rights);
        Some(Handle { slot: index, generation: e.generation })
    }
    pub fn check(&self, h: Handle, required: Rights) -> bool {
        self.entries.get(usize::from(h.slot)).is_some_and(|e|
            !e.retired && e.generation == h.generation &&
            e.rights.is_some_and(|r| r.contains(required)))
    }
    pub fn revoke(&mut self, h: Handle) -> bool {
        let Some(e) = self.entries.get_mut(usize::from(h.slot)) else { return false; };
        if e.retired || e.generation != h.generation || e.rights.is_none() { return false; }
        e.rights = None;
        match e.generation.checked_add(1) {
            Some(next) => e.generation = next,
            None => e.retired = true,
        }
        true
    }
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod boot {
    use super::*;
    use core::arch::asm;
    fn line(s: &[u8]) {
        for &b in s.iter().chain(b"\r\n".iter()) {
            for _ in 0..200_000 {
                let ready: u8;
                unsafe { asm!("in al, dx", in("dx") 0x3fdu16, out("al") ready, options(nomem, nostack, preserves_flags)); }
                if ready & 0x20 != 0 {
                    unsafe { asm!("out dx, al", in("dx") 0x3f8u16, in("al") b, options(nomem, nostack, preserves_flags)); }
                    break;
                }
            }
        }
    }
    fn finish(success: bool) -> ! {
        // QEMU laboratory debug-exit device only. Never a production backend.
        let value: u32 = if success { 0x10 } else { 0x11 };
        unsafe { asm!("out dx, eax", in("dx") 0xf4u16, in("eax") value, options(nomem, nostack)); }
        loop { unsafe { asm!("cli; hlt", options(nomem, nostack)); } }
    }
    #[no_mangle]
    pub extern "C" fn rust_entry() -> ! {
        line(b"BEE:RUST64");
        let mut t = Table::<4>::new();
        let Some(h) = t.mint(0, Rights::READ) else { finish(false); };
        if !t.check(h, Rights::READ) || t.check(h, Rights::WRITE) ||
            !t.revoke(h) || t.check(h, Rights::READ) ||
            Rights::from_bits(6).is_some() {
            line(b"BEE:FAIL"); finish(false);
        }
        line(b"BEE:CAPS:PASS");
        line(b"BEE:BOOT:PASS");
        finish(true)
    }
    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        line(b"BEE:PANIC");
        finish(false)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rights_reject_wx_and_unknown() {
        for bits in [0, 6, 7, 8, 255] { assert!(Rights::from_bits(bits).is_none()); }
        assert!(Rights::from_bits(5).is_some());
    }
    #[test]
    fn revoke_invalidates_stale_handle() {
        let mut t = Table::<1>::new();
        let h = t.mint(0, Rights::READ).unwrap();
        assert!(t.check(h, Rights::READ));
        assert!(!t.check(h, Rights::WRITE));
        assert!(t.mint(0, Rights::WRITE).is_none());
        assert!(t.revoke(h));
        let next = t.mint(0, Rights::WRITE).unwrap();
        assert_ne!(h, next);
        assert!(!t.check(h, Rights::READ));
        assert!(!t.revoke(h));
        assert!(t.check(next, Rights::WRITE));
    }
    #[test]
    fn exhausted_generation_is_permanently_retired() {
        let mut t = Table::<1>::new();
        t.entries[0].generation = u32::MAX;
        let h = t.mint(0, Rights::READ).unwrap();
        assert!(t.revoke(h));
        assert!(t.mint(0, Rights::READ).is_none());
        assert!(!t.check(h, Rights::READ));
    }
    #[test]
    fn invalid_slot_is_rejected() {
        let mut t = Table::<1>::new();
        assert!(t.mint(1, Rights::READ).is_none());
        assert!(t.mint(65536, Rights::READ).is_none());
    }
}
