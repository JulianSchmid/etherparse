#![no_std]
#![no_main]

use core::panic::PanicInfo;
// Link etherparse so this build checks its no_std dependencies.
use etherparse as _;

/// This function is called on panic.
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
