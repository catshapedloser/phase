// Presses keys in its own window, then reads them the way any program reads typed words.
extern "C" {
  fn GetStdHandle(which: i32) -> *mut u8;
  fn WriteConsoleInputW(h: *mut u8, keys: *u8, n: u32, put: *mut u8) -> i32;
}

fn press(letters: &[u32]) {
  let mut put: [u32; 1] = [0]
  for i in 0..letters.len {
    let key: [u32; 5] = [1, 1, 1, letters[i] << 16, 0]
    let _ = WriteConsoleInputW(GetStdHandle(-10), &key[0] as *u8, 1, &mut put[0] as *mut u8)
  }
}

fn main() {
  let typed: [u32; 14] = [74, 111, 115, 233, 32, 10003, 13, 13, 52, 50, 13, 97, 98, 13]
  press(&typed)
  let name = ask("Name? ")
  let empty = ask("Nothing? ")
  let n = ask("Number? ")
  println("you typed {name} ✓")
  save_file("typed.txt", format("[{name}] {name.len} [{empty}] [{n}]"))
}
