// Pure-.ph CLI stdin/stdout/stderr byte-buffer integration tests.
// Reads typed bytes, changes them and writes them back.

#test
fn test_01_stdout_stderr_byte_writes() {
  region r {
    let mut msg = alloc<u8>(6usize) in r
    // "PHASE\n"
    msg[0] = 80u8
    msg[1] = 72u8
    msg[2] = 65u8
    msg[3] = 83u8
    msg[4] = 69u8
    msg[5] = 10u8
    assert(write_stdout_bytes(msg) == 6i64)
    stdout_flush()

    let mut emsg = alloc<u8>(4usize) in r
    // "ERR\n"
    emsg[0] = 69u8
    emsg[1] = 82u8
    emsg[2] = 82u8
    emsg[3] = 10u8
    assert(write_stderr_bytes(emsg) == 4i64)
    stderr_flush()

    // 0-byte writes succeed cleanly
    let mut empty = alloc<u8>(0usize) in r
    assert(write_stdout_bytes(empty) == 0i64)
    assert(write_stderr_bytes(empty) == 0i64)
  }
}

#test
fn test_02_cli_arg_bytes_ergonomics() {
  region r {
    assert(cli_arg_count() >= 1i64)
    let mut arg0 = alloc<u8>(256usize) in r
    let n: i64 = cli_arg_bytes(0usize, arg0)
    assert(n > 0i64)
  }
}

pub fn main() -> i32 {
  region r {
    let mut line = alloc<u8>(64usize) in r
    // Line 1: "hello\n" -> len 5, bytes "hello"
    let n1: i64 = read_stdin_line(line)
    if n1 != 5i64 { return 1i32 }
    if line[0] != 104u8 || line[4] != 111u8 { return 2i32 }

    // Line 2: "phase\r\n" -> CRLF stripped, len 5, bytes "phase"
    let n2: i64 = read_stdin_line(&mut line[6usize..14usize])
    if n2 != 5i64 { return 3i32 }
    if line[6] != 112u8 || line[10] != 101u8 || line[0] != 104u8 { return 4i32 }

    // Raw byte buffer read: "RAW!" (4 bytes)
    let mut raw = alloc<u8>(16usize) in r
    raw[1] = 19u8
    raw[12] = 89u8
    let nr: i64 = read_stdin_bytes(&mut raw[2usize..12usize])
    if nr != 4i64 { return 5i32 }
    if raw[2] != 82u8 || raw[3] != 65u8 || raw[4] != 87u8 || raw[5] != 33u8 { return 6i32 }
    if raw[1] != 19u8 || raw[12] != 89u8 { return 9i32 }

    // Clean EOF checks
    if read_stdin_line(line) != -1i64 { return 7i32 }
    // A byte has the same width on its own, in a literal and in a view.
    let mut pair: [u8; 2] = [raw[2], raw[3]]
    let shifted = raw[2] << 2u8
    pair[0] = pair[0] << 2u8
    let window = &mut raw[2usize..4usize]
    window[0] = window[0] << 2u8
    if shifted as i64 != 72 || pair[0] as i64 != 72 || window[0] as i64 != 72 { return 10i32 }
    if window[1] != 65u8 || pair[1] != 65u8 { return 11i32 }

    if read_stdin_bytes(raw) != 0i64 { return 8i32 }

    // Write structured output to stdout and diag to stderr
    let mut ok_out = alloc<u8>(21usize) in r
    // "CLI_STDIO_BUFFERS_OK\n"
    ok_out[0] = 67u8
    ok_out[1] = 76u8
    ok_out[2] = 73u8
    ok_out[3] = 95u8
    ok_out[4] = 83u8
    ok_out[5] = 84u8
    ok_out[6] = 68u8
    ok_out[7] = 73u8
    ok_out[8] = 79u8
    ok_out[9] = 95u8
    ok_out[10] = 66u8
    ok_out[11] = 85u8
    ok_out[12] = 70u8
    ok_out[13] = 70u8
    ok_out[14] = 69u8
    ok_out[15] = 82u8
    ok_out[16] = 83u8
    ok_out[17] = 95u8
    ok_out[18] = 79u8
    ok_out[19] = 75u8
    ok_out[20] = 10u8
    if write_stdout_bytes(ok_out) != 21i64 { return 9i32 }
    stdout_flush()

    let mut err_out = alloc<u8>(10usize) in r
    // "STDERR_OK\n"
    err_out[0] = 83u8
    err_out[1] = 84u8
    err_out[2] = 68u8
    err_out[3] = 69u8
    err_out[4] = 82u8
    err_out[5] = 82u8
    err_out[6] = 95u8
    err_out[7] = 79u8
    err_out[8] = 75u8
    err_out[9] = 10u8
    if write_stderr_bytes(err_out) != 10i64 { return 10i32 }
    stderr_flush()
  }
  0i32
}
