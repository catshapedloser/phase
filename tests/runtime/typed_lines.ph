// Reads its input in every way there is, one after the other. Each reader has to go on where the
// one before it stopped. Run by crates/phase-cli/tests/ultra_step2_rt_abi_e2e.rs.
fn main() {
  println("line {read_line()}")
  println("byte {stdin_read_byte()}")
  let mut four: [u8; 4] = [0u8; 4]
  println("bytes {read_stdin_bytes(&mut four)} {four[0]} {four[3]}")
  let mut short: [u8; 3] = [0u8; 3]
  println("start of a line {read_stdin_line(&mut short)} {short[2]}")
  let name = ask("name? ")
  println("ask {name}")
}
