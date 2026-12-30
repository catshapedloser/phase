use std::core::crypto

fn main() {
    // 1. Constant-time helpers
    let a: [u8; 8] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8]
    let b: [u8; 8] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 9u8]
    assert(ct_eq(&a, &a, 8usize))
    assert(!ct_eq(&a, &b, 8usize))
    assert(ct_select_u64(1u64, 42u64, 99u64) == 42u64)
    assert(ct_select_u64(0u64, 42u64, 99u64) == 99u64)
    let mut sec: [u8; 16] = [0xAAu8; 16]
    assert(!ct_is_zero_bytes(&sec, 16usize))
    ct_zero(&mut sec, 16usize)
    assert(ct_is_zero_bytes(&sec, 16usize))
    sec[15] = 1u8
    assert(!ct_is_zero_bytes(&sec, 16usize))

    // 2. Checked u64 math
    let mut out_u64: [u64; 1] = [0u64; 1]
    assert(add_u64_checked(10u64, 20u64, &mut out_u64) && out_u64[0] == 30u64)
    assert(!add_u64_checked(0xFFFFFFFFFFFFFFFFu64, 1u64, &mut out_u64))
    assert(sub_u64_checked(100u64, 42u64, &mut out_u64) && out_u64[0] == 58u64)
    assert(!sub_u64_checked(41u64, 42u64, &mut out_u64))
    assert(mul_u64_checked(10u64, 20u64, &mut out_u64) && out_u64[0] == 200u64)
    assert(!mul_u64_checked(0xFFFFFFFFFFFFFFFFu64, 2u64, &mut out_u64))

    // 3. Capability sandbox
    let scope: u64 = 0xCAFEBABE12345678u64
    let mut cap = cap_mint(CAP_READ | CAP_FS_READ, scope)
    assert(cap_check(&cap, CAP_READ, scope))
    assert(!cap_check(&cap, CAP_WRITE, scope))
    assert(!cap_check(&cap, CAP_READ, scope + 1u64))
    assert(!cap_attenuate(&mut cap, 0xFFu32, CAP_READ | CAP_NET))
    assert(cap_attenuate(&mut cap, CAP_READ, CAP_READ))
    assert(cap_check(&cap, CAP_READ, scope))
    assert(!cap_check(&cap, CAP_FS_READ, scope))

    // 4. RFC 8439 Section 2.4.2 ChaCha20
    let mut ckey: [u8; 32] = [0u8; 32]
    for i in 0usize..32usize { ckey[i] = i as u8 }
    let cnonce: [u8; 12] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0x4au8, 0u8, 0u8, 0u8, 0u8]
    let pt_n: usize = 114usize
    let pt: [u8; 128] = [76u8, 97u8, 100u8, 105u8, 101u8, 115u8, 32u8, 97u8, 110u8, 100u8, 32u8, 71u8, 101u8, 110u8, 116u8, 108u8, 101u8, 109u8, 101u8, 110u8, 32u8, 111u8, 102u8, 32u8, 116u8, 104u8, 101u8, 32u8, 99u8, 108u8, 97u8, 115u8, 115u8, 32u8, 111u8, 102u8, 32u8, 39u8, 57u8, 57u8, 58u8, 32u8, 73u8, 102u8, 32u8, 73u8, 32u8, 99u8, 111u8, 117u8, 108u8, 100u8, 32u8, 111u8, 102u8, 102u8, 101u8, 114u8, 32u8, 121u8, 111u8, 117u8, 32u8, 111u8, 110u8, 108u8, 121u8, 32u8, 111u8, 110u8, 101u8, 32u8, 116u8, 105u8, 112u8, 32u8, 102u8, 111u8, 114u8, 32u8, 116u8, 104u8, 101u8, 32u8, 102u8, 117u8, 116u8, 117u8, 114u8, 101u8, 44u8, 32u8, 115u8, 117u8, 110u8, 115u8, 99u8, 114u8, 101u8, 101u8, 110u8, 32u8, 119u8, 111u8, 117u8, 108u8, 100u8, 32u8, 98u8, 101u8, 32u8, 105u8, 116u8, 46u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let plen: usize = pt_n
    let mut ct: [u8; 128] = [0u8; 128]
    let mut rt: [u8; 128] = [0u8; 128]
    chacha20_xor(&ckey, &cnonce, 1u32, &pt, &mut ct, plen)
    let exp_cc: [u8; 16] = [
        0x6eu8, 0x2eu8, 0x35u8, 0x9au8, 0x25u8, 0x68u8, 0xf9u8, 0x80u8,
        0x41u8, 0xbau8, 0x07u8, 0x28u8, 0xddu8, 0x0du8, 0x69u8, 0x81u8
    ]
    assert(ct_eq(&ct, &exp_cc, 16usize))
    chacha20_xor(&ckey, &cnonce, 1u32, &ct, &mut rt, plen)
    assert(ct_eq(&rt, &pt, plen))

    // 5. RFC 8439 Section 2.5.2 Poly1305
    let pkey: [u8; 32] = [
        0x85u8, 0xd6u8, 0xbeu8, 0x78u8, 0x57u8, 0x55u8, 0x6du8, 0x33u8,
        0x7fu8, 0x44u8, 0x52u8, 0xfeu8, 0x42u8, 0xd5u8, 0x06u8, 0xa8u8,
        0x01u8, 0x03u8, 0x80u8, 0x8au8, 0xfbu8, 0x0du8, 0xb2u8, 0xfdu8,
        0x4au8, 0xbfu8, 0xf6u8, 0xafu8, 0x41u8, 0x49u8, 0xf5u8, 0x1bu8
    ]
    let pmsg_len: usize = 34usize
    let pmsg: [u8; 64] = [67u8, 114u8, 121u8, 112u8, 116u8, 111u8, 103u8, 114u8, 97u8, 112u8, 104u8, 105u8, 99u8, 32u8, 70u8, 111u8, 114u8, 117u8, 109u8, 32u8, 82u8, 101u8, 115u8, 101u8, 97u8, 114u8, 99u8, 104u8, 32u8, 71u8, 114u8, 111u8, 117u8, 112u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let exp_poly: [u8; 16] = [
        0xa8u8, 0x06u8, 0x1du8, 0xc1u8, 0x30u8, 0x51u8, 0x36u8, 0xc6u8,
        0xc2u8, 0x2bu8, 0x8bu8, 0xafu8, 0x0cu8, 0x01u8, 0x27u8, 0xa9u8
    ]
    let mut ptag: [u8; 16] = [0u8; 16]
    poly1305_mac(&pkey, &pmsg, pmsg_len, &mut ptag)
    assert(ct_eq(&ptag, &exp_poly, 16usize))

    // 6. RFC 8439 Section 2.8.2 AEAD ChaCha20-Poly1305 + tamper rejection + zeroize
    let akey: [u8; 32] = [
        0x80u8,0x81u8,0x82u8,0x83u8,0x84u8,0x85u8,0x86u8,0x87u8,
        0x88u8,0x89u8,0x8au8,0x8bu8,0x8cu8,0x8du8,0x8eu8,0x8fu8,
        0x90u8,0x91u8,0x92u8,0x93u8,0x94u8,0x95u8,0x96u8,0x97u8,
        0x98u8,0x99u8,0x9au8,0x9bu8,0x9cu8,0x9du8,0x9eu8,0x9fu8
    ]
    let anonce: [u8; 12] = [
        0x07u8,0x00u8,0x00u8,0x00u8,0x40u8,0x41u8,0x42u8,0x43u8,0x44u8,0x45u8,0x46u8,0x47u8
    ]
    let aad: [u8; 12] = [
        0x50u8,0x51u8,0x52u8,0x53u8,0xc0u8,0xc1u8,0xc2u8,0xc3u8,0xc4u8,0xc5u8,0xc6u8,0xc7u8
    ]
    let exp_atag: [u8; 16] = [
        0x1au8,0xe1u8,0x0bu8,0x59u8,0x4fu8,0x09u8,0xe2u8,0x6au8,
        0x7eu8,0x90u8,0x2eu8,0xcbu8,0xd0u8,0x60u8,0x06u8,0x91u8
    ]
    let mut act: [u8; 128] = [0u8; 128]
    let mut adec: [u8; 128] = [0u8; 128]
    let mut atag: [u8; 16] = [0u8; 16]
    aead_chacha20_poly1305_seal(&akey, &anonce, &aad, 12usize, &pt, plen, &mut act, &mut atag)
    assert(ct_eq(&atag, &exp_atag, 16usize))
    assert(aead_chacha20_poly1305_open(&akey, &anonce, &aad, 12usize, &act, plen, &atag, &mut adec))
    assert(ct_eq(&adec, &pt, plen))
    let mut bad_aad: [u8; 12] = aad
    bad_aad[0] = bad_aad[0] ^ 1u8
    assert(!aead_chacha20_poly1305_open(&akey, &anonce, &bad_aad, 12usize, &act, plen, &atag, &mut adec))
    assert(ct_is_zero_bytes(&adec, plen))
    let mut bad_ct: [u8; 128] = act
    bad_ct[0] = bad_ct[0] ^ 1u8
    assert(!aead_chacha20_poly1305_open(&akey, &anonce, &aad, 12usize, &bad_ct, plen, &atag, &mut adec))
    assert(ct_is_zero_bytes(&adec, plen))
    let mut bad_tag: [u8; 16] = atag
    bad_tag[15] = bad_tag[15] ^ 1u8
    assert(!aead_chacha20_poly1305_open(&akey, &anonce, &aad, 12usize, &act, plen, &bad_tag, &mut adec))
    assert(ct_is_zero_bytes(&adec, plen))

    // 7. FIPS 180-4 SHA-256 ("", "abc")
    let mut digest: [u8; 32] = [0u8; 32]
    let empty: [u8; 1] = [0u8; 1]
    sha256(&empty, 0usize, &mut digest)
    let exp_sha_empty: [u8; 32] = [
        0xe3u8,0xb0u8,0xc4u8,0x42u8,0x98u8,0xfcu8,0x1cu8,0x14u8,
        0x9au8,0xfbu8,0xf4u8,0xc8u8,0x99u8,0x6fu8,0xb9u8,0x24u8,
        0x27u8,0xaeu8,0x41u8,0xe4u8,0x64u8,0x9bu8,0x93u8,0x4cu8,
        0xa4u8,0x95u8,0x99u8,0x1bu8,0x78u8,0x52u8,0xb8u8,0x55u8
    ]
    assert(ct_eq(&digest, &exp_sha_empty, 32usize))

    let abc: [u8; 3] = [97u8, 98u8, 99u8]
    sha256(&abc, 3usize, &mut digest)
    let exp_sha_abc: [u8; 32] = [
        0xbau8,0x78u8,0x16u8,0xbfu8,0x8fu8,0x01u8,0xcfu8,0xeau8,
        0x41u8,0x41u8,0x40u8,0xdeu8,0x5du8,0xaeu8,0x22u8,0x23u8,
        0xb0u8,0x03u8,0x61u8,0xa3u8,0x96u8,0x17u8,0x7au8,0x9cu8,
        0xb4u8,0x10u8,0xffu8,0x61u8,0xf2u8,0x00u8,0x15u8,0xadu8
    ]
    assert(ct_eq(&digest, &exp_sha_abc, 32usize))

    // 8. CRC32 & CRC32C check values
    let digits: [u8; 9] = [49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8, 56u8, 57u8]
    assert(crc32(&digits, 9usize) == 0xcbf43926u32)
    assert(crc32c(&digits, 9usize) == 0xe3069283u32)

    // 9. RFC 4648 Base64 encode & decode
    let fb: [u8; 6] = [102u8, 111u8, 111u8, 98u8, 97u8, 114u8]
    let mut b64: [u8; 16] = [0u8; 16]
    let mut dec: [u8; 16] = [0u8; 16]
    let elen = base64_encode_into(&fb, 6usize, &mut b64)
    assert(elen == 8usize)
    let exp_b64: [u8; 8] = [90u8, 109u8, 57u8, 118u8, 89u8, 109u8, 70u8, 121u8]
    assert(ct_eq(&b64, &exp_b64, 8usize))
    let dlen = base64_decode_into(&b64, elen, &mut dec)
    assert(dlen == 6i64)
    assert(ct_eq(&dec, &fb, 6usize))

    // Padding case: "f" -> "Zg=="
    let f1: [u8; 1] = [102u8]
    let e1 = base64_encode_into(&f1, 1usize, &mut b64)
    assert(e1 == 4usize)
    let exp_f1: [u8; 4] = [90u8, 103u8, 61u8, 61u8]
    assert(ct_eq(&b64, &exp_f1, 4usize))
    assert(base64_decode_into(&b64, e1, &mut dec) == 1i64 && dec[0] == 102u8)

    print_str("PASS std/core/crypto.ph: ct/checked/cap/chacha20/poly1305/aead/sha256/crc32/crc32c/base64 all EXACT")
}
