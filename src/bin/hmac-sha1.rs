#![no_std]
#![no_main]

// Reference Manual: file:///C:/Users/elopezpe/OneDrive/Documentos/PhD/micro/stm32eba55cg/rm0493-multiprotocol-wireless-bluetooth-low-energy-and-ieee802154-stm32wba5xxx-arm-based-32-bit-mcus-stmicroelectronics-en.pdf

use cortex_m::asm;
use cortex_m_rt::entry;
use defmt::info;
use stm32wba::stm32wba55;
use {defmt_rtt as _, panic_probe as _};

// NIST HMAC-SHA1 test vector: "Sample message for keylen = blocklen"
// Key (64 bytes, same for inner and outer hash)
const KEY: [u32; 16] = [
    0x00010203, 0x04050607, 0x08090A0B, 0x0C0D0E0F, 0x10111213, 0x14151617, 0x18191A1B, 0x1C1D1E1F,
    0x20212223, 0x24252627, 0x28292A2B, 0x2C2D2E2F, 0x30313233, 0x34353637, 0x38393A3B, 0x3C3D3E3F,
];

// Message: "Sample message for keylen = blocklen" (34 bytes)
// Last word contains only 2 valid bytes (16 bits), padded with zeros
const MESSAGE: [u32; 9] = [
    0x53616D70, // "Samp"
    0x6C65206D, // "le m"
    0x65737361, // "essa"
    0x67652066, // "ge f"
    0x6F72206B, // "or k"
    0x65796C65, // "eyle"
    0x6E3D626C, // "n=bl"
    0x6F636B6C, // "ockl"
    0x656E0000, // "en" — only 16 bits valid
];

const MESSAGE_LAST_WORD_BITS: u8 = 16;

// Expected HMAC-SHA1 result (from NIST / Reference Manual example):
// 5fd596ee 78d5553c 8ff4e72d 266dfd19 2366da29

#[entry]
unsafe fn main() -> ! {
    let p = stm32wba55::Peripherals::take().unwrap();
    let hash = &p.HASH;
    let clock = &p.RCC;
    let gpio = &p.GPIOA;

    // Enable HASH peripheral clock via RCC_AHB2ENR
    clock.rcc_ahb2enr().modify(|_, w| {
        w.hashen().set_bit();
        w.gpioaen().set_bit()
    });

    // PA12 as output (push-pull, low speed) for timing measurement
    gpio.gpioa_moder()
        .modify(|_, w| unsafe { w.mode12().bits(0b01) });
    gpio.gpioa_otyper().modify(|_, w| w.ot12().clear_bit());
    gpio.gpioa_ospeedr()
        .modify(|_, w| unsafe { w.ospeed12().bits(0b00) });
    gpio.gpioa_pupdr()
        .modify(|_, w| unsafe { w.pupd12().bits(0b00) });
    gpio.gpioa_bsrr().write(|w| w.br12().set_bit());

    // -------------------------------------------------------------------------
    // Step 1: Initialize HASH peripheral for HMAC-SHA1
    //   ALGO  = 00  → SHA-1
    //   MODE  = 1   → HMAC (not plain hash)
    //   DATATYPE = 00 → 32-bit words, no byte-swap
    //   LKEY  = 0   → key length ≤ 64 bytes (no pre-hashing needed)
    //   INIT  = 1   → reset and start
    // -------------------------------------------------------------------------
    hash.hash_cr().write(|w| {
        unsafe {
            w.algo()
                .bits(0b00) // SHA-1
                .datatype()
                .bits(0b00) // 32-bit data
        }
        .mode()
        .bit(true) // HMAC mode
        .lkey()
        .clear_bit() // Key ≤ 64 bytes
        .dmae()
        .clear_bit() // No DMA
        .init()
        .set_bit() // Initialize
    });
    info!("HMAC-SHA1: Step 1 — initialized (HMAC mode, SHA-1)");

    // -------------------------------------------------------------------------
    // Step 2: Feed inner hash key (64 bytes = 16 full 32-bit words)
    // -------------------------------------------------------------------------
    for &word in KEY.iter() {
        hash.hash_din().write(|w| unsafe { w.bits(word) });
    }

    // NBLW = 0 because the KEY is exactly 64 bytes, or 16 full 32-bit words
    hash.hash_str().write(|w| unsafe { w.nblw().bits(0) });

    // Key is 64 bytes — all words are full, NBLW = 0
    hash.hash_str().write(|w| w.dcal().set_bit());

    // Wait until the peripheral has finished processing the key and is ready
    // for the message (busy clears once the inner-key padding is done)
    while hash.hash_sr().read().dinis().bit_is_clear() {
        asm::nop();
    }
    info!("HMAC-SHA1: Step 2 — inner key loaded");

    // -------------------------------------------------------------------------
    // Step 3: Feed message ("Sample message for keylen = blocklen", 34 bytes)
    // -------------------------------------------------------------------------

    for &word in MESSAGE.iter() {
        hash.hash_din().write(|w| unsafe { w.bits(word) });
    }
    hash.hash_str()
        .write(|w| unsafe { w.nblw().bits(MESSAGE_LAST_WORD_BITS) });
    // Last word has only 16 valid bits — set NBLW and DCAL together
    hash.hash_str().write(|w| w.dcal().set_bit());

    // Wait until inner hash is complete and peripheral is ready for outer key
    while hash.hash_sr().read().dinis().bit_is_clear() {
        asm::nop();
    }
    info!("HMAC-SHA1: Step 3 — message loaded, inner hash complete");

    // -------------------------------------------------------------------------
    // Step 4: Feed outer hash key (same key, 64 bytes)
    // -------------------------------------------------------------------------
    for &word in KEY.iter() {
        hash.hash_din().write(|w| unsafe { w.bits(word) });
    }
    // Key is 64 bytes — all words are full, NBLW = 0
    hash.hash_str().write(|w| unsafe { w.nblw().bits(0) });

    hash.hash_str().write(|w| w.dcal().set_bit());

    // Wait for DCIS = 1: digest calculation complete
    while hash.hash_sr().read().dcis().bit_is_clear() {
        asm::nop();
    }

    gpio.gpioa_bsrr().write(|w| w.br12().set_bit()); // PA12 high (keep high — already set)
    gpio.gpioa_bsrr().write(|w| w.br12().set_bit()); // PA12 low — stop timing
    info!("HMAC-SHA1: Step 4 — outer key loaded, HMAC complete");

    info!("HMAC-SHA1 digest (HASH_HRx):");
    info!(
        "{:08x} {:08x} {:08x} {:08x} {:08x}",
        hash.hash_hr0().read().bits(),
        hash.hash_hr1().read().bits(),
        hash.hash_hr2().read().bits(),
        hash.hash_hr3().read().bits(),
        hash.hash_hr4().read().bits(),
    );
    info!("Expected:  5fd596ee 78d5553c 8ff4e72d 266dfd19 2366da29");

    loop {}
}
