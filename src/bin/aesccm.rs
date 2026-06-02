#![no_std]
#![no_main]

// Reference Manual: file:///C:/Users/elopezpe/OneDrive/Documentos/PhD/micro/stm32eba55cg/rm0493-multiprotocol-wireless-bluetooth-low-energy-and-ieee802154-stm32wba5xxx-arm-based-32-bit-mcus-stmicroelectronics-en.pdf

// use stm32wba::stm32wba55;
use cortex_m::asm;
use cortex_m_rt::entry;
use defmt::info;
use stm32_metapac::{self};
use stm32wba::stm32wba55 as _;
use {defmt_rtt as _, panic_probe as _};

// const KEY256: [u32; 8] = [
//     0x00112233, 0x44556677, 0x8899aabb, 0xccddeeff, 0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f,
// ];

const KEY128: [u32; 4] = [0x00112233, 0x44556677, 0x8899aabb, 0xccddeeff];

const IV128: [u32; 4] = [0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f];

const PLAINTEXT_BLOCKS: &[[u32; 4]] = &[
    [0x00112233, 0x44556677, 0x8899aabb, 0xccddeeff],
    // add more 16-byte blocks if needed
];

#[entry]
unsafe fn main() -> ! {
    info!("Starting");
    let nounce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
    let aad = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let msg = [0x20, 0x21, 0x22, 0x23];
    let key = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f,
    ];
    let tag_len = 4;

    let rcc = stm32_metapac::RCC;
    let aes = stm32_metapac::AES;

    // Select HSI as the RNG kernel clock source (default is LSE which may not be running)
    rcc.ccipr2()
        .modify(|w| w.set_rngsel(stm32_metapac::rcc::vals::Rngsel::HSI));

    // Enable HASH, RNG, and AES clocks
    rcc.ahb2enr().modify(|w| {
        w.set_hashen(true);
        w.set_rngen(true);
        w.set_aesen(true);
    });

    // CCM initialize
    info!("CCM initialize");
    // 1. Disable the AES peripheral, by clearing EN.
    // 2. Initialize the AES_CR register:
    // – Select CCM chaining mode (write CHMOD[2:0] with 0x4) in encryption or
    // decryption mode (write MODE[1:0] with 0x0 or 0x2). Do not write MODE[1:0] with
    // 0x1.
    // – Configure the data type, through DATATYPE[1:0]
    // – Configure the key size, through KEYSIZE.
    // – Select the key mode, using KMOD[1:0]. If the key comes from the SAES
    // peripheral, write KMOD[1:0] with 0x2, otherwise keep it at 0x0.
    // – Select the CCM initialization phase, by writing GCMPH[1:0] with 0x0.
    // 3. Write the B0 data in AES_IVRx registers according to Table 187.
    // 4. Write the key into the AES_KEYRx registers if KMOD[1:0] is at 0x0. If KMOD[1:0] is at
    // 0x2, the key is transferred from the SAES peripheral (see Section 25.4.14).
    // 5. Wait until KEYVALID is set (the key loading completed).
    // 6. Set EN to start the first mask calculation. The EN bit is automatically cleared when the
    // calculation is completed.
    // 7. Wait until the CCF flag in the AES_ISR register is set.
    // 8. Clear the CCF flag, by setting the CCF bit of the AES_ICR register

    info!("1. Disable the AES peripheral, by clearing EN.");
    aes.cr().modify(|w| w.set_en(false));

    info!("2. Initialize the AES_CR register");
    aes.cr().modify(|w| {
        w.set_chmod(stm32_metapac::aes::vals::Chmod::CCM);
        w.set_datatype(stm32_metapac::aes::vals::Datatype::NONE); // no swap: write from_be_bytes directly
        w.set_keysize(false); // false == 128, true == 256
        w.set_mode(stm32_metapac::aes::vals::Mode::MODE1); // Mode1 = enc, mode3=dec
        w.set_kmod(0x00);
        w.set_gcmph(stm32_metapac::aes::vals::Gcmph::INIT_PHASE);
    });

    info!("3. Write the B0 data in AES_IVRx registers according to Table 187");

    let mut b0 = [0u8; 16];

    // Build B0
    let l = 15 - nounce.len();
    b0[0] = ((l - 1) as u8) | ((((tag_len - 2) / 2) as u8) << 3);
    if aad.len() > 0 {
        b0[0] |= 0x40;
    }
    b0[1..1 + nounce.len()].copy_from_slice(&nounce);
    let payload_bytes = (msg.len() as u64).to_be_bytes();
    b0[16 - l..].copy_from_slice(&payload_bytes[8 - l..]);
    info!("B0: {=[u8]:02x}", b0);

    // Write the full B0 to IVR registers.
    // Table 187 describes modifications the hardware makes internally;
    // we must NOT pre-apply them — the hardware needs the full flags byte
    // (with Adata and M' bits) to initialize the CBC-MAC correctly.
    aes.ivr(3)
        .write_value(u32::from_be_bytes([b0[0], b0[1], b0[2], b0[3]]));
    aes.ivr(2)
        .write_value(u32::from_be_bytes([b0[4], b0[5], b0[6], b0[7]]));
    aes.ivr(1)
        .write_value(u32::from_be_bytes([b0[8], b0[9], b0[10], b0[11]]));
    aes.ivr(0)
        .write_value(u32::from_be_bytes([b0[12], b0[13], b0[14], b0[15]]));

    info!(
        "4. Write the key into the AES_KEYRx registers if KMOD[1:0] is at 0x0. If KMOD[1:0] is at 0x2, the key is transferred from the SAES peripheral (see Section 25.4.14)."
    );
    aes.keyr(3)
        .write_value(u32::from_be_bytes([key[0], key[1], key[2], key[3]]));
    aes.keyr(2)
        .write_value(u32::from_be_bytes([key[4], key[5], key[6], key[7]]));
    aes.keyr(1)
        .write_value(u32::from_be_bytes([key[8], key[9], key[10], key[11]]));
    aes.keyr(0)
        .write_value(u32::from_be_bytes([key[12], key[13], key[14], key[15]]));

    info!("5. Wait until KEYVALID is set (the key loading completed)");
    while !aes.sr().read().keyvalid() {
        asm::nop();
    }

    info!(
        "6. Set EN to start the first mask calculation. The EN bit is automatically cleared when the calculation is completed"
    );
    aes.cr().modify(|w| w.set_en(true));

    info!("7. Wait until the CCF flag in the AES_ISR register is set");
    while !aes.isr().read().ccf() {
        asm::nop();
    }
    info!("8. Clear the CCF flag, by setting the CCF bit of the AES_ICR register");
    aes.isr().write(|w| w.set_ccf(true));

    //CCM header phase
    // 9. Initialize header phase:
    // a) Prepare the first block of the (B1) data associated with the message, in
    // accordance with CCM chaining rules.
    // b) Select the CCM header phase, by writing GCMPH[1:0] with 0x1. Do not change
    // the other configurations written during the CCM initialization.
    // c) Enable the AES peripheral, by setting EN.
    // 10. Append header data:
    // a) If it is the last block and the associated data in the block is smaller than 16 bytes,
    // pad the remainder of the block with zeros.
    // b) Append the data block into AES as described in Section 25.4.5.
    // c) Repeat the step b) until the second-last associated data block is processed. For
    // the last block, follow the steps a) and b).

    info!("9. Initialize header phase:");
    info!(
        "9a. Prepare the first block of the (B1) data associated with the message, in accordance with CCM chaining rules"
    );
    // Build B1: encoded Len(A) prefix + A, zero-padded to 16 bytes
    let mut b1 = [0u8; 16];
    let a_len = aad.len();

    let header_len: usize = if a_len < 0xFF00 {
        // 2-byte encoding
        b1[0] = (a_len >> 8) as u8;
        b1[1] = (a_len & 0xFF) as u8;
        2
    } else {
        // 6-byte encoding (0xFF || 0xFE || [a]_32)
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

    info!("B1: {:02x}", b1);

    info!(
        "9b. Select the CCM header phase, by writing GCMPH[1:0] with 0x1. Do not change the other configurations written during the CCM initialization"
    );
    aes.cr()
        .modify(|w| w.set_gcmph(stm32_metapac::aes::vals::Gcmph::HEADER_PHASE));

    info!("9c. Enable the AES peripheral");
    aes.cr().modify(|w| w.set_en(true));

    info!("10. Append header data");

    // Feed B1 (contains the length encoding + first bytes of A, already zero-padded)
    for i in 0..4 {
        let word = u32::from_be_bytes([b1[i * 4], b1[i * 4 + 1], b1[i * 4 + 2], b1[i * 4 + 3]]);
        aes.dinr().write_value(word);
    }
    while !aes.isr().read().ccf() {
        asm::nop();
    }
    aes.isr().write(|w| w.set_ccf(true));

    // Feed remaining A blocks if A was too long to fit entirely in B1
    let mut aad_offset = copy_len;
    while aad_offset < a_len {
        let mut block = [0u8; 16];
        let chunk = (a_len - aad_offset).min(16);
        block[..chunk].copy_from_slice(&aad[aad_offset..aad_offset + chunk]);

        for i in 0..4 {
            let word = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
            aes.dinr().write_value(word);
        }
        while !aes.isr().read().ccf() {
            asm::nop();
        }
        aes.isr().write(|w| w.set_ccf(true));

        aad_offset += chunk;
    }

    info!("Header phase done.");

    // CCM payload phase
    info!("11a. Select CCM payload phase (GCMPH = 0x2)");
    aes.cr()
        .modify(|w| w.set_gcmph(stm32_metapac::aes::vals::Gcmph::PAYLOAD_PHASE));
    // 11b: EN already set from header phase, no need to re-enable

    info!("12. Append payload data");
    let msg_len = msg.len();
    let mut ciphertext = [0u8; 4]; // same length as msg
    let mut msg_offset = 0;

    while msg_offset < msg_len {
        // 12a: zero-pad last block if smaller than 16 bytes
        let mut block = [0u8; 16];
        let chunk = (msg_len - msg_offset).min(16);
        block[..chunk].copy_from_slice(&msg[msg_offset..msg_offset + chunk]);

        info!("block: {:02x}", block);
        // 12b: write block to DINR
        for i in 0..4 {
            let word = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
            aes.dinr().write_value(word);
        }
        while !aes.isr().read().ccf() {
            asm::nop();
        }

        // 12b: read ciphertext from DOUTR
        let mut out_block = [0u8; 16];
        for i in 0..4 {
            let word: u32 = aes.doutr().read();
            out_block[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }

        aes.isr().write(|w| w.set_ccf(true));

        // 12c: copy only the valid bytes (discard padding on last block)
        let valid = chunk.min(msg_len - msg_offset);
        ciphertext[msg_offset..msg_offset + valid].copy_from_slice(&out_block[..valid]);

        msg_offset += chunk;
    }

    info!("Ciphertext: {=[u8]:02x}", ciphertext);

    // CCM finalization
    info!("13. Select CCM final phase (GCMPH = 0x3)");
    aes.cr()
        .modify(|w| w.set_gcmph(stm32_metapac::aes::vals::Gcmph::FINAL_PHASE));

    info!("14. Wait until CCF flag is set");
    while !aes.isr().read().ccf() {
        asm::nop();
    }

    info!("15. Read authentication tag from AES_DOUTR");
    let mut tag_full = [0u8; 16];
    for i in 0..4 {
        let word = aes.doutr().read();
        let bytes = word.to_be_bytes();
        tag_full[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }

    info!("16. Clear CCF flag");
    aes.isr().write(|w| w.set_ccf(true));

    info!("17. Disable AES peripheral");
    aes.cr().modify(|w| w.set_en(false));

    // Mask tag to the requested tag_len bytes
    let tag = &tag_full[..tag_len];
    info!("Tag ({} bytes): {=[u8]:02x}", tag_len, tag);

    loop {}
}
