use std::core::blake3

fn eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i: usize = 0usize;
    while i < 32usize {
        if a[i] != b[i] {
            return false;
        }
        i = i + 1usize;
    }
    true
}

fn main() {
    let mut out: [u8; 32] = [0u8; 32];

    // Vector 1: empty ""
    // af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
    let empty: [u8; 1] = [0u8; 1];
    blake3(&empty, 0usize, &mut out);
    let exp_empty: [u8; 32] = [
        0xafu8, 0x13u8, 0x49u8, 0xb9u8, 0xf5u8, 0xf9u8, 0xa1u8, 0xa6u8,
        0xa0u8, 0x40u8, 0x4du8, 0xeau8, 0x36u8, 0xdcu8, 0xc9u8, 0x49u8,
        0x9bu8, 0xcbu8, 0x25u8, 0xc9u8, 0xadu8, 0xc1u8, 0x12u8, 0xb7u8,
        0xccu8, 0x9au8, 0x93u8, 0xcau8, 0xe4u8, 0x1fu8, 0x32u8, 0x62u8
    ];
    assert(eq32(&out, &exp_empty));

    // Vector 2: "abc"
    // 6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85
    let abc: [u8; 3] = [97u8, 98u8, 99u8];
    blake3(&abc, 3usize, &mut out);
    let exp_abc: [u8; 32] = [
        0x64u8, 0x37u8, 0xb3u8, 0xacu8, 0x38u8, 0x46u8, 0x51u8, 0x33u8,
        0xffu8, 0xb6u8, 0x3bu8, 0x75u8, 0x27u8, 0x3au8, 0x8du8, 0xb5u8,
        0x48u8, 0xc5u8, 0x58u8, 0x46u8, 0x5du8, 0x79u8, 0xdbu8, 0x03u8,
        0xfdu8, 0x35u8, 0x9cu8, 0x6cu8, 0xd5u8, 0xbdu8, 0x9du8, 0x85u8
    ];
    assert(eq32(&out, &exp_abc));

    // Vector 3: 1025 bytes of (i % 251) (official BLAKE3 test_vectors.json input_len=1025)
    // d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444
    let mut seq: [u8; 1025] = [0u8; 1025];
    let mut i: usize = 0usize;
    while i < 1025usize {
        seq[i] = (i % 251usize) as u8;
        i = i + 1usize;
    }
    blake3(&seq, 1025usize, &mut out);
    let exp_1025: [u8; 32] = [
        0xd0u8, 0x02u8, 0x78u8, 0xaeu8, 0x47u8, 0xebu8, 0x27u8, 0xb3u8,
        0x4fu8, 0xaeu8, 0xcfu8, 0x67u8, 0xb4u8, 0xfeu8, 0x26u8, 0x3fu8,
        0x82u8, 0xd5u8, 0x41u8, 0x29u8, 0x16u8, 0xc1u8, 0xffu8, 0xd9u8,
        0x7cu8, 0x8cu8, 0xb7u8, 0xfbu8, 0x81u8, 0x4bu8, 0x84u8, 0x44u8
    ];
    assert(eq32(&out, &exp_1025));

    println("PASS std/core/blake3.ph: empty/abc/1025-byte multi-chunk vectors all EXACT");
}
