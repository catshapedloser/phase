fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

fn eval_if_block_f64(adv: f64, rlen: f64, ref_len: f64) -> f64 {
    let scale: f64 = if adv >= 0.0 {
        let denom: f64 = if rlen > ref_len { rlen } else { ref_len };
        let ratio: f64 = ref_len / denom;
        clamp_f64(ratio, 0.25, 1.0)
    } else {
        let raw: f64 = ref_len / rlen;
        clamp_f64(raw, 0.25, 1.0)
    };
    scale
}

// A completed block may lend its stack slot to a later binding.
// The old value and its type must both disappear at that boundary.
fn check_slot_reuse() -> bool {
    let x = 7
    if true { let previous = 42 }
    let x = region shadow { x + 1 }
    if true { let decimal = 1.0f32 }
    let sum = par reduce(+, 0) for i in 0..3 { i + 1 }
    x == 8 && sum == 6
}

fn store_text(dest: &mut [str], data: &[u8]) {
    dest[0usize] = bytes_to_str(data, data.len)
}

fn check_saved_text() -> bool {
    region data {
        let text = alloc<str>(1usize) in data
        let raw = alloc<u8>(2usize) in data
        raw[0usize] = 79u8
        raw[1usize] = 75u8
        store_text(text, raw)
        text[0usize].len() == 2usize && str_byte(text[0usize], 1usize) == 75u8
    }
}

// A string may leave the function that built it, then be stored by a
// second function through a slice of a caller's array. Test both lifetimes.
#inline(never)
fn make_text(n: usize, first: u8) -> str {
    region local {
        let bytes = alloc<u8>(n) in local
        for i in 0usize..n { bytes[i] = first + (i % 20usize) as u8 }
        bytes_to_str(bytes, n)
    }
}

#inline(never)
fn save_pair(dest: &mut [str], n: usize) {
    let first = make_text(n, 65u8)
    dest[0usize] = first
    dest[1usize] = make_text(n + 1usize, 97u8)
}

fn check_saved_pair() -> bool {
    region outer {
        let words = alloc<str>(6usize) in outer
        save_pair(&mut words[1usize..3usize], 17usize)
        save_pair(&mut words[3usize..5usize], 4097usize)
        for j in 1usize..5usize {
            let base = if j < 3usize { 17usize } else { 4097usize }
            let even = j % 2usize == 0usize
            let n = if even { base + 1usize } else { base }
            let first = if even { 97u8 } else { 65u8 }
            if words[j].len() != n { return false }
            for i in 0usize..n {
                if str_byte(words[j], i) != first + (i % 20usize) as u8 { return false }
            }
        }
        true
    }
}

struct Point { x: i64 }

fn check_region_copy() -> bool {
    let mut a = Point(7)
    let b = region snapshot { a }
    a.x = 42
    b.x == 7
}

// Spreadsheet rounding builds a scale with a loop in one arm. Both
// branches must reach the join, and inner names must leave with the arm.
fn check_scale(digits: i64) -> bool {
    let scale = 3
    let factor = if digits == 2 { 100.0 } else {
        let mut places = digits
        if places > 12 { places = 12 }
        let mut scale = 1.0
        for i in 0..places { scale = scale * 10.0 }
        scale
    }
    let expected = if digits == 2 { 100.0 } else { 1000.0 }
    factor == expected && scale == 3
}

fn check_width(flag: bool) -> bool {
    let values = [if flag { let mut b = 254u8; b += 1u8; b } else { 2u8 }, 300]
    let other = if flag {
        let mut x = par reduce(+, 0) for i in 0..3 { i }
        if x > 1 { 12 } else { 16 }
    } else { 8 }
    values[1] + 1 == 301 && other == (if flag { 12 } else { 8 })
}

// A block that returns a reference must still edit the selected point.
fn check_selected(flag: bool) -> bool {
    let mut p = Point(10)
    let mut q = Point(17)
    let mut selected = if flag {
        let mut i = 0
        i += 1;
        &mut p
    } else {
        let mut j = 0
        j += 1;
        let alias = &mut q
        alias
    }
    selected.x += 4
    let pair = p.x * 100 + q.x
    pair == (if flag { 1417 } else { 1021 })
}

fn check_inner_loop() -> bool {
    let total = 63 + if true {
        let mut x = 0
        for i in 0..3 {
            if i == 0 { continue }
            if i == 2 { break }
            x += 7
        }
        x
    } else { 1 }
    total == 70
}

fn advance(p: &mut Point) -> i64 {
    p.x += 1
    p.x
}

// Ordinary values are snapshots. Only an explicit reference shares edits.
fn check_value_copy(flag: bool) -> bool {
    let mut original = Point(41)
    let value = if flag {
        let mut draft = original
        let alias = &mut draft
        let now = advance(alias)
        draft.x + now
    } else {
        let before = original
        let now = advance(&mut original)
        before.x + now
    }
    if flag { original.x == 41 && value == 84 } else { original.x == 42 && value == 83 }
}

fn advance_index(counter: &mut [i64]) -> usize {
    let i = counter[0]
    counter[0] += 1
    i as usize
}

fn check_single_update() -> bool {
    let mut values = [4, 6, 8]
    let mut counter = [0]
    values[advance_index(&mut counter)] += 1
    values[if true { let mut i = 0usize; i += 1usize; i } else { 0usize }] += 3
    values[if true { let mut p = Point(2); let q = &mut p; q.x as usize } else { 1usize }] -= 1
    counter[0] == 1 && values[0] == 5 && values[1] == 9 && values[2] == 7
}

fn change_item(values: &mut [i64]) -> i64 {
    values[0] = 4
    1
}

// Choose the slot first. Read its contents only after the right side runs.
fn check_update_order() -> bool {
    let mut a = [2, 4]
    let mut i = 0usize
    a[i] += if true { i = 1usize; change_item(&mut a) } else { 0 }
    let mut x = 2
    x -= if true { x = 9; 2 } else { 0 }
    a[0] == 5 && a[1] == 4 && i == 1usize && x == 7
}

// Changing the name cannot change an already selected list's length.
fn check_bound_snapshot() -> bool {
    region r {
        let mut selected = alloc<i64>(3usize) in r
        let next = alloc<i64>(1usize) in r
        selected[1] = 12
        selected[1] += if true { selected = next; 3 } else { 0 }
        selected.len == 1usize && selected[0] == 0
    }
}

fn write_if(values: &mut [i64], skip: bool) -> () {
    if skip { return () }
    values[0] = 5
}

fn check_statement_tail(flag: bool) -> bool {
    let mut a = [2]
    write_if(&mut a, flag)
    let y = if flag {
        let mut n = 1
        if n == 1 { n += 4 }; n
    } else {
        let x = 3
        if match x { 3 => true, _ => false } { 10 } else { 12 }
    }
    let byte = if flag { let mut x: u8 = 255; x } else { 8u8 }
    let next = (byte + 1) as i64
    if flag { a[0] == 2 && y == 5 && next == 0 } else { a[0] == 5 && y == 10 && next == 9 }
}

// The first brace may be part of the subject. A new line can also
// start a negative expression after a complete statement.
fn check_nested(n: i64) -> bool {
    let value = if n > 0 {
        let mut x = n
        if x == 1 { x += 4 }
        -x + 10
    } else {
        let key = n + 2
        match key + { let q = 1; q } { 3 => 11, _ => 12 }
    }
    let negated = if n > 0 {
        let y = n + 1
        if !{ y == 2 } { 1 } else { 2 }
    } else {
        match !{ n == 0 } { true => 3, false => 4 }
    }
    let total = if n > 0 {
        match par reduce(+, 0) for i in 0..4 { i } { 6 => 11, _ => 12 }
    } else {
        match par reduce(+, par reduce(+, 0) for i in 0..4 { i }) for j in 0..3 { j } {
            9 => 11, _ => 12
        }
    }
    total == 11 && value == (if n > 0 { 5 } else { 11 }) && negated == (if n > 0 { 2 } else { 4 })
}

// Reading a header returns its end position and its byte count together.
// A later call must not change either saved component.
fn header_span(start: u64, count: u32) -> (u64, u32) {
    if count == 0u32 { return (start, 0u32) }
    (start + (count as u64), count)
}

fn check_split() -> bool {
    let (pos, rest) = header_span(4294967296u64, 5u32)
    let (end, empty) = header_span(3u64, 0u32)
    pos == 4294967301u64 && rest == 5u32 && end == 3u64 && empty == 0u32
}

fn main() -> i32 {
    // 1. Standalone block expression with multiple let bindings + shadowing
    let x: i64 = 10;
    let v1: i64 = {
        let a: i64 = x + 5;
        let x: i64 = a * 2;
        x - 3
    };
    if v1 != 27 { return 1; }
    if x != 10 { return 2; }

    // 2. Nested block-valued if/else-if/else expressions (i64)
    let v2: i64 = if x > 20 {
        let t: i64 = 100;
        t + 1
    } else if x == 10 {
        let b: i64 = x + 4;
        let c: i64 = b * 3;
        c - 4
    } else {
        let z: i64 = 0;
        z
    };
    if v2 != 38 { return 3; }

    // 3. Block-valued if expression with f64 let bindings (matching RLVR pattern)
    let s1: f64 = eval_if_block_f64(1.5, 200.0, 100.0);
    if s1 < 0.499 || s1 > 0.501 { return 4; }
    let s2: f64 = eval_if_block_f64(-1.0, 50.0, 100.0);
    if s2 < 0.999 || s2 > 1.001 { return 5; }
    let s3: f64 = eval_if_block_f64(0.5, 50.0, 100.0);
    if s3 < 0.999 || s3 > 1.001 { return 6; }

    // 4. Sequenced expression statements inside a block expression
    let v3: i64 = {
        let mut k: i64 = 1;
        let m: i64 = k + 2;
        m * 10 + v1 + v2
    };
    if v3 != 95 { return 7; }

    if !check_slot_reuse() { return 8; }
    if !check_saved_text() { return 9; }
    if !check_region_copy() { return 10; }
    if !check_saved_pair() { return 11; }
    if !check_scale(2) || !check_scale(3) { return 12; }
    if !check_width(true) || !check_width(false) { return 13; }
    if !check_selected(true) || !check_selected(false) { return 14; }
    if !check_inner_loop() { return 15; }
    if !check_value_copy(true) || !check_value_copy(false) { return 16; }
    if !check_single_update() { return 17; }
    if !check_update_order() { return 18; }
    if !check_bound_snapshot() { return 19; }
    if !check_statement_tail(true) || !check_statement_tail(false) { return 20; }
    if !check_nested(1) || !check_nested(0) { return 21; }
    if !check_split() { return 22; }
    return 65;
}
