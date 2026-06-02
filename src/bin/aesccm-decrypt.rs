#![no_std]
#![no_main]

use cortex_m::asm;
use cortex_m_rt::entry;
use defmt::info;
use stm32_metapac::{self};
use stm32wba::stm32wba55 as _;
use {defmt_rtt as _, panic_probe as _};

#[entry]
unsafe fn main() -> ! {
    info!("Starting CCM decryption");

    let nounce = [0x10u8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
    let aad    = [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let key    = [0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
                  0x48,   0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f];
    let ciphertext   = [0x71u8, 0x62, 0x01, 0x5b];
    let received_tag = [0x4du8, 0xac, 0x25, 0x5d];
    let tag_len = 4usize;

    let rcc = stm32_metapac::RCC;
    let aes = stm32_metapac::AES;

    rcc.ccipr2().modify(|w| w.set_rngsel(stm32_metapac::rcc::vals::Rngsel::HSI));
    rcc.ahb2enr().modify(|w| {
        w.set_hashen(true);
        w.set_rngen(true);
        w.set_aesen(true);
    });

    // --- Init phase ---
    info!("1. Disable AES");
    aes.cr().modify(|w| w.set_en(false));

    info!("2. Configure AES_CR for CCM decryption");
    aes.cr().modify(|w| {
        w.set_chmod(stm32_metapac::aes::vals::Chmod::CCM);
        w.set_datatype(stm32_metapac::aes::vals::Datatype::NONE);
        w.set_keysize(false);
        w.set_mode(stm32_metapac::aes::vals::Mode::MODE3); // decryption
        w.set_kmod(0x00);
        w.set_gcmph(stm32_metapac::aes::vals::Gcmph::INIT_PHASE);
    });

    info!("3. Build B0 and write to IVR");
    let mut b0 = [0u8; 16];
    let l = 15 - nounce.len();
    b0[0] = ((l - 1) as u8) | ((((tag_len - 2) / 2) as u8) << 3);
    if aad.len() > 0 {
        b0[0] |= 0x40;
    }
    b0[1..1 + nounce.len()].copy_from_slice(&nounce);
    let payload_bytes = (ciphertext.len() as u64).to_be_bytes();
    b0[16 - l..].copy_from_slice(&payload_bytes[8 - l..]);
    info!("B0: {=[u8]:02x}", b0);

    aes.ivr(3).write_value(u32::from_be_bytes([b0[0],  b0[1],  b0[2],  b0[3]]));
    aes.ivr(2).write_value(u32::from_be_bytes([b0[4],  b0[5],  b0[6],  b0[7]]));
    aes.ivr(1).write_value(u32::from_be_bytes([b0[8],  b0[9],  b0[10], b0[11]]));
    aes.ivr(0).write_value(u32::from_be_bytes([b0[12], b0[13], b0[14], b0[15]]));

    info!("4. Write key");
    aes.keyr(3).write_value(u32::from_be_bytes([key[0],  key[1],  key[2],  key[3]]));
    aes.keyr(2).write_value(u32::from_be_bytes([key[4],  key[5],  key[6],  key[7]]));
    aes.keyr(1).write_value(u32::from_be_bytes([key[8],  key[9],  key[10], key[11]]));
    aes.keyr(0).write_value(u32::from_be_bytes([key[12], key[13], key[14], key[15]]));

    info!("5. Wait for KEYVALID");
    while !aes.sr().read().keyvalid() {
        asm::nop();
    }

    info!("6. Enable AES to start init computation");
    aes.cr().modify(|w| w.set_en(true));

    info!("7. Wait for CCF");
    while !aes.isr().read().ccf() {
        asm::nop();
    }
    info!("8. Clear CCF");
    aes.isr().write(|w| w.set_ccf(true));

    // --- Header phase ---
    info!("9. Header phase");
    let mut b1 = [0u8; 16];
    let a_len = aad.len();
    let header_len: usize = if a_len < 0xFF00 {
        b1[0] = (a_len >> 8) as u8;
        b1[1] = (a_len & 0xFF) as u8;
        2
    } else {
        b1[0] = 0xFF;
        b1[1] = 0xFE;
        b1[2] = (a_len >> 24) as u8;
        b1[3] = (a_len >> 16) as u8;
        b1[4] = (a_len >> 8) as u8;
        b1[5] = (a_len & 0xFF) as u8;
        6
    };
    let copy_len = a_len.min(16 - header_len);
    b1[header_len..header_len + copy_len].copy_from_slice(&aad[..copy_len]);
    info!("B1: {=[u8]:02x}", b1);

    aes.cr().modify(|w| w.set_gcmph(stm32_metapac::aes::vals::Gcmph::HEADER_PHASE));
    aes.cr().modify(|w| w.set_en(true));

    for i in 0..4 {
        let word = u32::from_be_bytes([b1[i*4], b1[i*4+1], b1[i*4+2], b1[i*4+3]]);
        aes.dinr().write_value(word);
    }
    while !aes.isr().read().ccf() { asm::nop(); }
    aes.isr().write(|w| w.set_ccf(true));

    let mut aad_offset = copy_len;
    while aad_offset < a_len {
        let mut block = [0u8; 16];
        let chunk = (a_len - aad_offset).min(16);
        block[..chunk].copy_from_slice(&aad[aad_offset..aad_offset + chunk]);
        for i in 0..4 {
            let word = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]);
            aes.dinr().write_value(word);
        }
        while !aes.isr().read().ccf() { asm::nop(); }
        aes.isr().write(|w| w.set_ccf(true));
        aad_offset += chunk;
    }

    // --- Payload phase: feed ciphertext, read plaintext ---
    info!("10. Payload phase (decrypt)");
    aes.cr().modify(|w| w.set_gcmph(stm32_metapac::aes::vals::Gcmph::PAYLOAD_PHASE));

    let ct_len = ciphertext.len();
    let mut plaintext = [0u8; 4];
    let mut ct_offset = 0;

    while ct_offset < ct_len {
        let mut block = [0u8; 16];
        let chunk = (ct_len - ct_offset).min(16);
        block[..chunk].copy_from_slice(&ciphertext[ct_offset..ct_offset + chunk]);

        // For the last block in CCM decryption, set NPBLB so the hardware
        // zero-masks the padding bytes before feeding them into the CBC-MAC.
        // Without this, AES(CTR) XOR 0 ≠ 0 so the "padding" plaintext bytes
        // are non-zero and corrupt the MAC.
        let is_last = ct_offset + chunk >= ct_len;
        if is_last && chunk < 16 {
            let npblb = (16 - chunk) as u8;
            aes.cr().modify(|w| w.set_npblb(npblb));
        }

        for i in 0..4 {
            let word = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]);
            aes.dinr().write_value(word);
        }
        while !aes.isr().read().ccf() { asm::nop(); }

        let mut out_block = [0u8; 16];
        for i in 0..4 {
            let word: u32 = aes.doutr().read();
            out_block[i*4..i*4+4].copy_from_slice(&word.to_be_bytes());
        }
        aes.isr().write(|w| w.set_ccf(true));

        let valid = chunk.min(ct_len - ct_offset);
        plaintext[ct_offset..ct_offset + valid].copy_from_slice(&out_block[..valid]);
        ct_offset += chunk;
    }

    info!("Plaintext:     {=[u8]:02x}", plaintext);
    info!("Expected:      [20, 21, 22, 23]");

    // --- Final phase: compute and verify tag ---
    info!("11. Final phase");
    aes.cr().modify(|w| w.set_gcmph(stm32_metapac::aes::vals::Gcmph::FINAL_PHASE));

    while !aes.isr().read().ccf() { asm::nop(); }

    let mut tag_full = [0u8; 16];
    for i in 0..4 {
        let word: u32 = aes.doutr().read();
        tag_full[i*4..i*4+4].copy_from_slice(&word.to_be_bytes());
    }
    aes.isr().write(|w| w.set_ccf(true));

    aes.cr().modify(|w| w.set_en(false));

    let computed_tag = &tag_full[..tag_len];
    info!("Computed tag:  {=[u8]:02x}", computed_tag);
    info!("Received tag:  {=[u8]:02x}", received_tag);

    if computed_tag == received_tag {
        info!("Tag OK — decryption successful");
    } else {
        info!("Tag MISMATCH — message rejected");
    }

    loop {}
}
