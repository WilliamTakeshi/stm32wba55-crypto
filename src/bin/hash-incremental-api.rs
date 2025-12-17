#![no_std]
#![no_main]

// Reference Manual: file:///C:/Users/elopezpe/OneDrive/Documentos/PhD/micro/stm32eba55cg/rm0493-multiprotocol-wireless-bluetooth-low-energy-and-ieee802154-stm32wba5xxx-arm-based-32-bit-mcus-stmicroelectronics-en.pdf

// use stm32wba::stm32wba55;
use cortex_m::asm;
use cortex_m_rt::entry;
use defmt::info;
use stm32wba::stm32wba55;
use {defmt_rtt as _, panic_probe as _};

const MESSAGE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

// Static variable to store the hash result
static mut HASH_RESULT: [u32; 8] = [0; 8];

#[entry]
fn main() -> ! {
    // Access peripherals via PAC
    let p = stm32wba55::Peripherals::take().unwrap();
    let hash = &p.HASH;
    let clock = &p.RCC;

    // Enable HASH peripheral clock via RCC_AHB2ENR register
    // HASH peripheral is located on AHB2
    clock.rcc_ahb2enr().modify(|_, w| {
        w.hashen().set_bit();
        w.gpioaen().set_bit()
    });

    // Reset HASH peripheral
    hash.hash_cr().write(|w| w.init().set_bit());
    while hash.hash_cr().read().init().bit_is_set() {
        asm::nop();
    }
    info!("HASH peripheral initialized");

    // Configure for SHA-256 mode. HASH_CR pg844 Reference Manual
    hash.hash_cr().write(
        |w| {
            unsafe {
                w.algo().bits(0b11); // Set to SHA2-256 algorithm (11)
                w.datatype().bits(0b10) // 10: 32-bit data
            };
            w.mode().clear_bit(); // 0: Hash mode (not HMAC)
            w.dmae().clear_bit(); // Bit 3: No DMA (0)
            w.init().set_bit()
        }, // Complete the initialization by setting to 1 the INIT bit in HASH_CR (pg835)
    );

    // Check that the peripheral is ready (not busy)
    if hash.hash_sr().read().busy().bit_is_set() {
        info!("WARNING: HASH peripheral is busy before data input!");
    } else {
        info!("HASH peripheral is ready for data input");
    }

    for chunk in MESSAGE.chunks(4) {
        let b0 = chunk.get(0).copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let b3 = chunk.get(3).copied().unwrap_or(0);

        let word = u32::from_le_bytes([b0, b1, b2, b3]);

        hash.hash_din().write(|w| unsafe { w.bits(word) });
    }
    let total_bytes = (8 * MESSAGE.len() % 32) as u8;

    hash.hash_str()
        .write(|w| unsafe { w.nblw().bits(total_bytes) });

    hash.hash_str().write(|w| w.dcal().set_bit());

    // Wait for busy bit to clear
    while hash.hash_sr().read().busy().bit_is_set() {
        asm::nop();
    }

    // Also check that DCAL bit has been cleared by hardware
    while hash.hash_sr().read().dcis().bit_is_clear() {
        asm::nop();
    }

    // Read hash result from HASH_HR0-HASH_HR7
    unsafe {
        HASH_RESULT[0] = hash.hash_hr0().read().bits();
        HASH_RESULT[1] = hash.hash_hr1().read().bits();
        HASH_RESULT[2] = hash.hash_hr2().read().bits();
        HASH_RESULT[3] = hash.hash_hr3().read().bits();
        HASH_RESULT[4] = hash.hash_hr4().read().bits();
        HASH_RESULT[5] = hash.hash_hr5().read().bits();
        HASH_RESULT[6] = hash.hash_hr6().read().bits();
        HASH_RESULT[7] = hash.hash_hr7().read().bits();
    }

    // Output the original hash result
    info!("SHA-256 hash (as-is from registers):");
    info!(
        "{:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
        unsafe { HASH_RESULT[0] },
        unsafe { HASH_RESULT[1] },
        unsafe { HASH_RESULT[2] },
        unsafe { HASH_RESULT[3] },
        unsafe { HASH_RESULT[4] },
        unsafe { HASH_RESULT[5] },
        unsafe { HASH_RESULT[6] },
        unsafe { HASH_RESULT[7] }
    );

    loop {}
}
