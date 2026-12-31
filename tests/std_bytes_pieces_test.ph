// next_byte and copy_part in std/bytes.ph against plain loops, at every length and start that
// changes which path they take: under 8 bytes, 8 to 16, over 16, and the last bytes of a buffer.
use std::bytes::{next_byte, copy_part}

fn fill(a: &mut [u8], seed: u64) {
  let mut x = seed
  for i in 0..a.len {
    x = x ^ (x << 13)
    x = x ^ (x >> 7)
    x = x ^ (x << 17)
    // Few values, with 9, 11 and 138 beside 10: one bit away from the newline searched for.
    let pick = x % 40
    a[i] = if pick == 0 { 10 } else if pick < 14 { 11 } else if pick < 27 { 9 } else { 138 }
  }
}

#test
fn next_byte_matches_a_plain_loop() {
  let mut a: [u8; 75] = [0; 75]
  for round in 0..40 {
    fill(&mut a, 77 + round as u64)
    for from in 0..76usize {
      for end in 0..76usize {
        let mut want = from
        while want < end && a[want] != 10 { want += 1 }
        assert(next_byte(&a, 10, from, end) == want)
      }
    }
  }
}

#test
fn copy_part_copies_that_part_only() {
  let mut from: [u8; 90] = [0; 90]
  fill(&mut from, 5)
  for i in 0..90usize { from[i] = from[i] ^ (i as u8) }
  for len in 0..71usize {
    for shift in 0..10usize {
      let mut to: [u8; 90] = [200; 90]
      copy_part(&mut to, shift, &from, 19 - shift, len)
      for i in 0..90usize {
        let want = if i >= shift && i < shift + len { from[19 - shift + i - shift] } else { 200 }
        assert(to[i] == want)
      }
    }
  }
}
