#![no_std]
#![no_main]

// Reference Manual: file:///C:/Users/elopezpe/OneDrive/Documentos/PhD/micro/stm32eba55cg/rm0493-multiprotocol-wireless-bluetooth-low-energy-and-ieee802154-stm32wba5xxx-arm-based-32-bit-mcus-stmicroelectronics-en.pdf

// use stm32wba::stm32wba55;
use cortex_m::asm;
use cortex_m_rt::entry;
use defmt::info;
use stm32wba::stm32wba55;
use {defmt_rtt as _, panic_probe as _};
const MESSAGE: [u32; 4] = [0xA41A41A1, 0x2A799548, 0x211C410C, 0x65D8133A];

#[entry]
unsafe fn main() -> ! {
    // Access peripherals via PAC
    let p = stm32wba55::Peripherals::take().unwrap();
    let hash = &p.HASH;
    let clock = &p.RCC;
    let gpio = &p.GPIOA;

    // Enable HASH peripheral clock via RCC_AHB2ENR register
    // HASH peripheral is located on AHB2
    clock.rcc_ahb2enr().modify(|_, w| {
        w.hashen().set_bit();
        w.gpioaen().set_bit()
    });

    // set pin to putput mode
    gpio.gpioa_moder()
        .modify(|_, w| unsafe { w.mode12().bits(0b01) }); // PA15 as output
    // set output type to push-pull
    gpio.gpioa_otyper().modify(|_, w| w.ot12().clear_bit());
    // set speed to low
    gpio.gpioa_ospeedr()
        .modify(|_, w| unsafe { w.ospeed12().bits(0b00) });
    // no pull-up/pull-down
    gpio.gpioa_pupdr()
        .modify(|_, w| unsafe { w.pupd12().bits(0b00) });
    // set initial state to low
    gpio.gpioa_bsrr().write(|w| w.br12().set_bit());

    // Reset HASH peripheral
    hash.hash_cr().write(|w| w.init().set_bit());
    while hash.hash_cr().read().init().bit_is_set() {
        asm::nop();
    }
    info!("HASH peripheral initialized");

    // Configure for SHA-1 mode. HASH_CR pg844 Reference Manual
    hash.hash_cr().write(
        |w| {
            unsafe {
                w.algo()
                    .bits(0b00) // Set to SHA2-1 algorithm (00)
                    .mode()
                    .bit(false) // 0: Hash mode (not HMAC)
                    .datatype()
                    .bits(0b00) // 10: 32-bit data
            }
            .dmae()
            .clear_bit() // Bit 3: No DMA (0)
            .init()
            .set_bit()
        }, // Complete the initialization by setting to 1 the INIT bit in HASH_CR (pg835)
    );

    // Check that the peripheral is ready (not busy)
    if hash.hash_sr().read().busy().bit_is_set() {
        info!("WARNING: HASH peripheral is busy before data input!");
    } else {
        info!("HASH peripheral is ready for data input");
    }

    // let word = 0x61626300;
    for &word in MESSAGE.iter() {
        hash.hash_din().write(|w| unsafe { w.bits(word) });
    }

    // All 256 bits are valid (no partial word)
    hash.hash_str().write(|w| unsafe { w.nblw().bits(0) });

    info!("Starting HASH computation");
    gpio.gpioa_bsrr().write(|w| w.bs12().set_bit());

    hash.hash_str().write(|w| w.dcal().set_bit());

    // Wait for busy bit to clear
    while hash.hash_sr().read().busy().bit_is_set() {
        asm::nop();
    }

    // Also check that DCAL bit has been cleared by hardware
    while hash.hash_sr().read().dcis().bit_is_clear() {
        asm::nop();
    }
    gpio.gpioa_bsrr().write(|w| w.br12().set_bit());
    info!("Hash calculation complete");

    // info!("Expected hash for 'abc': ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad");
    // Output the original hash result
    info!("SHA-1 hash (as-is from registers):");
    info!(
        "{:08x} {:08x} {:08x} {:08x} {:08x}",
        hash.hash_hr0().read().bits(),
        hash.hash_hr1().read().bits(),
        hash.hash_hr2().read().bits(),
        hash.hash_hr3().read().bits(),
        hash.hash_hr4().read().bits(),
    );

    loop {}
}
