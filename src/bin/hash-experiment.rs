#![no_std]
#![no_main]

use cortex_m::asm;
use cortex_m_rt::entry;
use defmt::info;
use stm32wba::stm32wba55;
use {defmt_rtt as _, panic_probe as _};

#[derive(defmt::Format)]
struct SavedContext {
    csr: [u32; 54],
    str: u32,
    imr: u32,
    cr: u32,
}

#[entry]
fn main() -> ! {
    let p = stm32wba55::Peripherals::take().unwrap();
    let hash = &p.HASH;
    let clock = &p.RCC;

    let mut hash_result: [u32; 8] = [0; 8];

    let mut ctx_a = SavedContext {
        csr: [0; 54],
        str: 0,
        imr: 0,
        cr: 0,
    };

    // Enable HASH clock
    clock.rcc_ahb2enr().modify(|_, w| w.hashen().set_bit());

    // -----------------------------
    // HASH A: Start and feed "a"
    // -----------------------------
    init_sha256(hash);

    // Feed first part of A ("a")
    for _ in 0..17 {
        hash.hash_din()
            .write(|w| unsafe { w.bits(u32::from_le_bytes([b'a', b'b', b'c', b'0'])) });
    }

    // hash.hash_str().write(|w| w.dcal().set_bit());

    // -----------------------------
    // SUSPEND HASH A
    // -----------------------------
    save_context(hash, &mut ctx_a);
    info!("Saved context of Hash A after 'a'");

    // -----------------------------
    // HASH B (independent hash of 'xyz')
    // -----------------------------
    init_sha256(hash);

    hash.hash_din()
        .write(|w| unsafe { w.bits(u32::from_le_bytes([b'x', b'y', b'z', b'0'])) });
    hash.hash_str().write(|w| unsafe { w.nblw().bits(24) }); // 3 bytes = 24 bits
    hash.hash_str().write(|w| w.dcal().set_bit());

    wait_busy(hash);
    read_digest(hash, &mut hash_result);
    info!("Final SHA-256('xyz'): 3608bca");
    info!(
        "{:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
        hash_result[0],
        hash_result[1],
        hash_result[2],
        hash_result[3],
        hash_result[4],
        hash_result[5],
        hash_result[6],
        hash_result[7]
    );
    info!("Hash B done (xyz)");

    // // -----------------------------
    // // RESUME HASH A
    // // -----------------------------
    init_sha256(hash);

    info!("Resuming Hash A: {}", ctx_a);
    restore_context(hash, &ctx_a);
    info!("Restored context of Hash A");

    // Continue feeding A ("ab")
    hash.hash_din()
        .write(|w| unsafe { w.bits(u32::from_le_bytes([b'a', b'b', b'0', b'0'])) });
    hash.hash_str().write(|w| unsafe { w.nblw().bits(16) }); // total "abc"
    hash.hash_str().write(|w| w.dcal().set_bit());

    wait_busy(hash);

    // Read final digest of A
    read_digest(hash, &mut hash_result);

    info!("Final SHA-256('abc0ab'): 865b3b8");
    info!(
        "{:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
        hash_result[0],
        hash_result[1],
        hash_result[2],
        hash_result[3],
        hash_result[4],
        hash_result[5],
        hash_result[6],
        hash_result[7]
    );

    loop {}
}

// --------------------------------------------------------------
// Helpers
// --------------------------------------------------------------

fn init_sha256(hash: &stm32wba55::HASH) {
    // Reset HASH state
    hash.hash_cr().write(|w| w.init().set_bit());
    while hash.hash_cr().read().init().bit_is_set() {}

    // Configure SHA-256, 8-bit datatype
    hash.hash_cr().write(|w| {
        w.mode().clear_bit(); // hash mode
        w.dmae().clear_bit();
        unsafe {
            w.algo().bits(0b11); // SHA2-256
            w.datatype().bits(0b10); // 8-bit input
        }
        w.init().set_bit() // launch new context
    });
}

fn save_context(hash: &stm32wba55::HASH, out: &mut SavedContext) {
    // BUSY must be 0 (you handled this before calling save)
    out.imr = hash.hash_imr().read().bits();
    out.str = hash.hash_str().read().bits();
    out.cr = hash.hash_cr().read().bits();

    // Save CSR registers (0..37 always; 38..53 only for HMAC)
    for i in 0..54 {
        out.csr[i] = read_csr(hash, i);
    }
}

fn restore_context(hash: &stm32wba55::HASH, ctx: &SavedContext) {
    hash.hash_cr().modify(|_, w| w.init().clear_bit());
    // 1. Restore IMR, STR, CR (with INIT=0!)
    hash.hash_imr().write(|w| unsafe { w.bits(ctx.imr) });
    hash.hash_str().write(|w| unsafe { w.bits(ctx.str) });
    hash.hash_cr().write(|w| {
        w.mode().clear_bit(); // hash mode
        w.dmae().clear_bit();
        unsafe {
            w.algo().bits(0b11); // SHA2-256
            w.datatype().bits(0b10) // 8-bit input
        }
        // w.init().set_bit() // launch new context
    });
    // Ensure INIT = 0 before we manually set it

    // 2. Set INIT to reload STR/CR context into hardware
    hash.hash_cr().modify(|_, w| w.init().set_bit());
    while hash.hash_cr().read().init().bit_is_set() {}

    // 3. Restore CSR registers AFTER INIT has reinitialized the core
    for i in 0..54 {
        write_csr(hash, i, ctx.csr[i]);
    }
}
fn wait_busy(hash: &stm32wba55::HASH) {
    while hash.hash_sr().read().busy().bit_is_set() {
        asm::nop();
    }
    while hash.hash_sr().read().dcis().bit_is_clear() {
        asm::nop();
    }
}

fn read_digest(hash: &stm32wba55::HASH, out: &mut [u32; 8]) {
    out[0] = hash.hash_hr0().read().bits();
    out[1] = hash.hash_hr1().read().bits();
    out[2] = hash.hash_hr2().read().bits();
    out[3] = hash.hash_hr3().read().bits();
    out[4] = hash.hash_hr4().read().bits();
    out[5] = hash.hash_hr5().read().bits();
    out[6] = hash.hash_hr6().read().bits();
    out[7] = hash.hash_hr7().read().bits();
}

fn read_csr(hash: &stm32wba55::HASH, idx: usize) -> u32 {
    match idx {
        0 => hash.hash_csr0().read().bits(),
        1 => hash.hash_csr1().read().bits(),
        2 => hash.hash_csr2().read().bits(),
        3 => hash.hash_csr3().read().bits(),
        4 => hash.hash_csr4().read().bits(),
        5 => hash.hash_csr5().read().bits(),
        6 => hash.hash_csr6().read().bits(),
        7 => hash.hash_csr7().read().bits(),
        8 => hash.hash_csr8().read().bits(),
        9 => hash.hash_csr9().read().bits(),
        10 => hash.hash_csr10().read().bits(),
        11 => hash.hash_csr11().read().bits(),
        12 => hash.hash_csr12().read().bits(),
        13 => hash.hash_csr13().read().bits(),
        14 => hash.hash_csr14().read().bits(),
        15 => hash.hash_csr15().read().bits(),
        16 => hash.hash_csr16().read().bits(),
        17 => hash.hash_csr17().read().bits(),
        18 => hash.hash_csr18().read().bits(),
        19 => hash.hash_csr19().read().bits(),
        20 => hash.hash_csr20().read().bits(),
        21 => hash.hash_csr21().read().bits(),
        22 => hash.hash_csr22().read().bits(),
        23 => hash.hash_csr23().read().bits(),
        24 => hash.hash_csr24().read().bits(),
        25 => hash.hash_csr25().read().bits(),
        26 => hash.hash_csr26().read().bits(),
        27 => hash.hash_csr27().read().bits(),
        28 => hash.hash_csr28().read().bits(),
        29 => hash.hash_csr29().read().bits(),
        30 => hash.hash_csr30().read().bits(),
        31 => hash.hash_csr31().read().bits(),
        32 => hash.hash_csr32().read().bits(),
        33 => hash.hash_csr33().read().bits(),
        34 => hash.hash_csr34().read().bits(),
        35 => hash.hash_csr35().read().bits(),
        36 => hash.hash_csr36().read().bits(),
        37 => hash.hash_csr37().read().bits(),
        38 => hash.hash_csr38().read().bits(),
        39 => hash.hash_csr39().read().bits(),
        40 => hash.hash_csr40().read().bits(),
        41 => hash.hash_csr41().read().bits(),
        42 => hash.hash_csr42().read().bits(),
        43 => hash.hash_csr43().read().bits(),
        44 => hash.hash_csr44().read().bits(),
        45 => hash.hash_csr45().read().bits(),
        46 => hash.hash_csr46().read().bits(),
        47 => hash.hash_csr47().read().bits(),
        48 => hash.hash_csr48().read().bits(),
        49 => hash.hash_csr49().read().bits(),
        50 => hash.hash_csr50().read().bits(),
        51 => hash.hash_csr51().read().bits(),
        52 => hash.hash_csr52().read().bits(),
        53 => hash.hash_csr53().read().bits(),
        _ => unreachable!(),
    }
}

fn write_csr(hash: &stm32wba55::HASH, idx: usize, value: u32) {
    match idx {
        0 => hash.hash_csr0().write(|w| unsafe { w.bits(value) }),
        1 => hash.hash_csr1().write(|w| unsafe { w.bits(value) }),
        2 => hash.hash_csr2().write(|w| unsafe { w.bits(value) }),
        3 => hash.hash_csr3().write(|w| unsafe { w.bits(value) }),
        4 => hash.hash_csr4().write(|w| unsafe { w.bits(value) }),
        5 => hash.hash_csr5().write(|w| unsafe { w.bits(value) }),
        6 => hash.hash_csr6().write(|w| unsafe { w.bits(value) }),
        7 => hash.hash_csr7().write(|w| unsafe { w.bits(value) }),
        8 => hash.hash_csr8().write(|w| unsafe { w.bits(value) }),
        9 => hash.hash_csr9().write(|w| unsafe { w.bits(value) }),
        10 => hash.hash_csr10().write(|w| unsafe { w.bits(value) }),
        11 => hash.hash_csr11().write(|w| unsafe { w.bits(value) }),
        12 => hash.hash_csr12().write(|w| unsafe { w.bits(value) }),
        13 => hash.hash_csr13().write(|w| unsafe { w.bits(value) }),
        14 => hash.hash_csr14().write(|w| unsafe { w.bits(value) }),
        15 => hash.hash_csr15().write(|w| unsafe { w.bits(value) }),
        16 => hash.hash_csr16().write(|w| unsafe { w.bits(value) }),
        17 => hash.hash_csr17().write(|w| unsafe { w.bits(value) }),
        18 => hash.hash_csr18().write(|w| unsafe { w.bits(value) }),
        19 => hash.hash_csr19().write(|w| unsafe { w.bits(value) }),
        20 => hash.hash_csr20().write(|w| unsafe { w.bits(value) }),
        21 => hash.hash_csr21().write(|w| unsafe { w.bits(value) }),
        22 => hash.hash_csr22().write(|w| unsafe { w.bits(value) }),
        23 => hash.hash_csr23().write(|w| unsafe { w.bits(value) }),
        24 => hash.hash_csr24().write(|w| unsafe { w.bits(value) }),
        25 => hash.hash_csr25().write(|w| unsafe { w.bits(value) }),
        26 => hash.hash_csr26().write(|w| unsafe { w.bits(value) }),
        27 => hash.hash_csr27().write(|w| unsafe { w.bits(value) }),
        28 => hash.hash_csr28().write(|w| unsafe { w.bits(value) }),
        29 => hash.hash_csr29().write(|w| unsafe { w.bits(value) }),
        30 => hash.hash_csr30().write(|w| unsafe { w.bits(value) }),
        31 => hash.hash_csr31().write(|w| unsafe { w.bits(value) }),
        32 => hash.hash_csr32().write(|w| unsafe { w.bits(value) }),
        33 => hash.hash_csr33().write(|w| unsafe { w.bits(value) }),
        34 => hash.hash_csr34().write(|w| unsafe { w.bits(value) }),
        35 => hash.hash_csr35().write(|w| unsafe { w.bits(value) }),
        36 => hash.hash_csr36().write(|w| unsafe { w.bits(value) }),
        37 => hash.hash_csr37().write(|w| unsafe { w.bits(value) }),
        38 => hash.hash_csr38().write(|w| unsafe { w.bits(value) }),
        39 => hash.hash_csr39().write(|w| unsafe { w.bits(value) }),
        40 => hash.hash_csr40().write(|w| unsafe { w.bits(value) }),
        41 => hash.hash_csr41().write(|w| unsafe { w.bits(value) }),
        42 => hash.hash_csr42().write(|w| unsafe { w.bits(value) }),
        43 => hash.hash_csr43().write(|w| unsafe { w.bits(value) }),
        44 => hash.hash_csr44().write(|w| unsafe { w.bits(value) }),
        45 => hash.hash_csr45().write(|w| unsafe { w.bits(value) }),
        46 => hash.hash_csr46().write(|w| unsafe { w.bits(value) }),
        47 => hash.hash_csr47().write(|w| unsafe { w.bits(value) }),
        48 => hash.hash_csr48().write(|w| unsafe { w.bits(value) }),
        49 => hash.hash_csr49().write(|w| unsafe { w.bits(value) }),
        50 => hash.hash_csr50().write(|w| unsafe { w.bits(value) }),
        51 => hash.hash_csr51().write(|w| unsafe { w.bits(value) }),
        52 => hash.hash_csr52().write(|w| unsafe { w.bits(value) }),
        53 => hash.hash_csr53().write(|w| unsafe { w.bits(value) }),
        _ => unreachable!(),
    };
}
