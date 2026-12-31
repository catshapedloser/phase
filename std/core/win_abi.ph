// std/core/win_abi.ph: Windows, spoken to in Phase.
//
// Phase programs and the library ask the system for things by their Linux names: open, read, stat,
// readdir. Windows has none of those. phasec links this file into every program it builds on
// Windows and sends each such call here (see `windows_names` in crates/phase-codegen/src/windows.rs):
// `phase_win_open` answers for `open`. The answers are laid out the way Linux on Intel lays them
// out, so nothing above this file has to know which system it runs on.
//
// Good to know:
//  - A file number is the Windows handle itself. Handles are multiples of 4, so 0, 1 and 2 are free
//    to mean typed input, output and errors.
//  - Names go in as UTF-8 with either slash, and come out as UTF-8 with forward slashes.
//  - A program that writes to a pipe nobody reads any more stops, as it does on Linux.
//  - No C and no C library in here, only what Windows itself offers.

extern "C" {
  fn GetStdHandle(which: i32) -> *mut u8;
  fn GetLastError() -> u32;
  fn ExitProcess(code: u32);
  fn CloseHandle(h: *mut u8) -> i32;
  fn GetFileType(h: *mut u8) -> u32;
  fn GetConsoleMode(h: *mut u8, mode: *mut u8) -> i32;
  fn GetConsoleOutputCP() -> u32;
  fn SetConsoleOutputCP(cp: u32) -> i32;
  fn ReadConsoleW(h: *mut u8, buf: *mut u8, n: u32, got: *mut u8, ctl: *u8) -> i32;
  fn ReadFile(h: *mut u8, buf: *mut u8, n: u32, got: *mut u8, at: *mut u8) -> i32;
  fn WriteFile(h: *mut u8, buf: *u8, n: u32, put: *mut u8, at: *mut u8) -> i32;
  fn CreateFileW(name: *u8, access: u32, share: u32, sec: *u8, how: u32, flags: u32, like: *u8) -> *mut u8;
  fn SetFilePointerEx(h: *mut u8, move_by: i64, now_at: *mut u8, from: u32) -> i32;
  fn SetEndOfFile(h: *mut u8) -> i32;
  fn FlushFileBuffers(h: *mut u8) -> i32;
  fn CreatePipe(r: *mut u8, w: *mut u8, sec: *u8, size: u32) -> i32;
  fn GetCommandLineW() -> *u8;
  fn CommandLineToArgvW(line: *u8, count: *mut u8) -> *mut u8;
  fn LocalFree(p: *mut u8) -> *mut u8;
  fn MultiByteToWideChar(cp: u32, flags: u32, s: *u8, n: i32, out: *mut u8, room: i32) -> i32;
  fn WideCharToMultiByte(cp: u32, flags: u32, s: *u8, n: i32, out: *mut u8, room: i32, d: *u8, u: *mut u8) -> i32;
  fn CreateFileMappingW(h: *mut u8, sec: *u8, protect: u32, high: u32, low: u32, name: *u8) -> *mut u8;
  fn MapViewOfFile(m: *mut u8, access: u32, high: u32, low: u32, n: usize) -> *mut u8;
  fn UnmapViewOfFile(at: *mut u8) -> i32;
  fn VirtualAlloc(at: *mut u8, n: usize, how: u32, protect: u32) -> *mut u8;
  fn VirtualFree(at: *mut u8, n: usize, how: u32) -> i32;
  fn GetProcessHeap() -> *mut u8;
  fn HeapAlloc(heap: *mut u8, flags: u32, n: usize) -> *mut u8;
  fn HeapReAlloc(heap: *mut u8, flags: u32, p: *mut u8, n: usize) -> *mut u8;
  fn HeapFree(heap: *mut u8, flags: u32, p: *mut u8) -> i32;
  fn HeapSize(heap: *mut u8, flags: u32, p: *u8) -> usize;
  fn VirtualQuery(at: *u8, out: *mut u8, n: usize) -> usize;
  fn GetFileInformationByHandle(h: *mut u8, out: *mut u8) -> i32;
  fn GetFileInformationByHandleEx(h: *mut u8, what: i32, out: *mut u8, n: u32) -> i32;
  fn GetTempPathW(room: u32, out: *mut u8) -> u32;
  fn GetFileAttributesW(name: *u8) -> u32;
  fn SetFileAttributesW(name: *u8, attrs: u32) -> i32;
  fn DeleteFileW(name: *u8) -> i32;
  fn CreateDirectoryW(name: *u8, sec: *u8) -> i32;
  fn RemoveDirectoryW(name: *u8) -> i32;
  fn MoveFileExW(a: *u8, b: *u8, flags: u32) -> i32;
  fn CreateHardLinkW(made: *u8, old: *u8, sec: *u8) -> i32;
  fn CreateSymbolicLinkW(made: *u8, target: *u8, flags: u32) -> u8;
  fn SetCurrentDirectoryW(name: *u8) -> i32;
  fn GetFinalPathNameByHandleW(h: *mut u8, out: *mut u8, room: u32, flags: u32) -> u32;
  fn DeviceIoControl(h: *mut u8, code: u32, a: *u8, an: u32, b: *mut u8, bn: u32, got: *mut u8, o: *mut u8) -> i32;
  fn SetFileTime(h: *mut u8, made: *u8, read: *u8, written: *u8) -> i32;
  fn GetDiskFreeSpaceExW(name: *u8, mine: *mut u8, all: *mut u8, free: *mut u8) -> i32;
  fn FindFirstFileW(name: *u8, out: *mut u8) -> *mut u8;
  fn FindNextFileW(h: *mut u8, out: *mut u8) -> i32;
  fn FindClose(h: *mut u8) -> i32;
  fn GetActiveProcessorCount(group: u32) -> u32;
  fn QueryPerformanceCounter(out: *mut u8) -> i32;
  fn QueryPerformanceFrequency(out: *mut u8) -> i32;
  fn GetSystemTimePreciseAsFileTime(out: *mut u8);
  fn GetCurrentThread() -> *mut u8;
  fn GetThreadTimes(t: *mut u8, a: *mut u8, b: *mut u8, k: *mut u8, u: *mut u8) -> i32;
  fn GetTimeZoneInformationForYear(year: u32, zone: *u8, out: *mut u8) -> i32;
  fn FileTimeToSystemTime(ft: *u8, st: *mut u8) -> i32;
  fn SystemTimeToFileTime(st: *u8, ft: *mut u8) -> i32;
  fn SystemTimeToTzSpecificLocalTime(zone: *u8, utc: *u8, here: *mut u8) -> i32;
  fn GetEnvironmentVariableW(name: *u8, out: *mut u8, room: u32) -> u32;
  fn SetEnvironmentVariableW(name: *u8, value: *u8) -> i32;
  fn Sleep(ms: u32);
  fn SystemFunction036(out: *mut u8, n: u32) -> u8;
  fn GetComputerNameExW(kind: i32, out: *mut u8, room: *mut u8) -> i32;
  fn GetCurrentProcessId() -> u32;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  // Made by phasec next to this file: zeroed memory for a typed line that was only partly read.
  fn phase_win_typed() -> *mut u8;
}

const NONE: usize = 0usize
const BAD: usize = 18446744073709551615usize   // INVALID_HANDLE_VALUE
const UTF8: u32 = 65001u32
const WIDE: usize = 65536usize                 // bytes of room for a name in UTF-16
const NAME: usize = 98304usize                 // and for the same name in UTF-8
const SHARE_ALL: u32 = 7u32
const FOLDERS_TOO: u32 = 33554432u32           // FILE_FLAG_BACKUP_SEMANTICS
const NOT_THROUGH: u32 = 2097152u32            // FILE_FLAG_OPEN_REPARSE_POINT
const IS_READONLY: u32 = 1u32
const IS_FOLDER: u32 = 16u32
const IS_REPARSE: u32 = 1024u32
const NO_FILE: u32 = 4294967295u32
const TICKS_TO_1970: i64 = 116444736000000000i64   // 100 ns steps from 1601 to 1970

// Reading and writing plain memory.

fn peek64(at: usize) -> u64 {
  let mut v: [u64; 1] = [0u64]
  let _ = memcpy(&mut v[0] as *mut u8, at as *u8, 8usize)
  v[0]
}

fn peek32(at: usize) -> u32 {
  let mut v: [u32; 1] = [0u32]
  let _ = memcpy(&mut v[0] as *mut u8, at as *u8, 4usize)
  v[0]
}

fn peek16(at: usize) -> usize {
  let mut v: [u16; 1] = [0u16]
  let _ = memcpy(&mut v[0] as *mut u8, at as *u8, 2usize)
  v[0] as usize
}

fn peek8(at: usize) -> u8 {
  let mut v: [u8; 1] = [0u8]
  let _ = memcpy(&mut v[0] as *mut u8, at as *u8, 1usize)
  v[0]
}

fn poke64(at: usize, val: u64) {
  let v: [u64; 1] = [val]
  let _ = memcpy(at as *mut u8, &v[0] as *u8, 8usize)
}

fn poke32(at: usize, val: u32) {
  let v: [u32; 1] = [val]
  let _ = memcpy(at as *mut u8, &v[0] as *u8, 4usize)
}

fn poke16(at: usize, val: usize) {
  let v: [u16; 1] = [val as u16]
  let _ = memcpy(at as *mut u8, &v[0] as *u8, 2usize)
}

fn poke8(at: usize, val: u8) {
  let v: [u8; 1] = [val]
  let _ = memcpy(at as *mut u8, &v[0] as *u8, 1usize)
}

fn text_len(at: usize) -> usize {
  let mut n: usize = 0usize
  while peek8(at + n) != 0u8 { n += 1usize }
  n
}

fn text_is(at: usize, s: str) -> bool {
  let mut i: usize = 0usize
  while i < s.len {
    if peek8(at + i) != str_byte(s, i) { return false }
    i += 1usize
  }
  peek8(at + i) == 0u8
}

fn take(n: usize) -> usize { HeapAlloc(GetProcessHeap(), 8u32, n) as usize }

fn give(at: usize) {
  if at != NONE { let _ = HeapFree(GetProcessHeap(), 0u32, at as *mut u8) }
}

// Memory a program asks for. An ordinary piece is a plain piece of the heap that every program on
// Windows is given. The C library of Windows takes its own from the same heap, so Phase and C code,
// ready-made libraries too, can grow and free what the other one made.
//
// Windows lines memory up to 16 bytes and no further. A piece that has to be lined up to more starts
// somewhere inside a bigger one. The 16 bytes in front of it say where that one starts, twice: once
// mixed with `MADE_HERE` and its own address, so `free` can tell it from an ordinary piece, and once
// where `_aligned_free` of the C library looks. phasec sends `free` and `realloc` in linked C files
// here (see `C_MEMORY` in crates/phase-codegen/src/windows.rs), so those know such a piece as well.
// Only a separate DLL doesn't: it has to give one back with `_aligned_free`.

const MADE_HERE: u64 = 5782993514372185137u64
const LINED_UP: usize = 16usize
const PAGE: usize = 4096usize

fn mark_of(raw: usize, at: usize) -> u64 { (raw as u64) ^ MADE_HERE ^ ((at as u64) << 7u64) }

fn make(align: usize, n: usize, flags: u32) -> usize {
  if n > 9223372036854775807usize - 2147483648usize { return NONE }
  if align <= LINED_UP { return HeapAlloc(GetProcessHeap(), flags, n) as usize }
  let raw = HeapAlloc(GetProcessHeap(), flags, n + align + LINED_UP) as usize
  if raw == NONE { return NONE }
  let at = (raw + LINED_UP + align - 1usize) & (BAD ^ (align - 1usize))
  poke64(at - 16usize, mark_of(raw, at))
  poke64(at - 8usize, raw as u64)
  at
}

// Whether the page that holds `at` is there and may be read.
fn can_read(at: usize) -> bool {
  let mut facts: [u64; 6] = [0u64; 6]
  if VirtualQuery(at as *u8, &mut facts[0] as *mut u8, 48usize) == 0usize { return false }
  let state = facts[4] & 4294967295u64
  let protect = facts[4] >> 32u64
  state == 4096u64 && protect != 0u64 && (protect & 257u64) == 0u64
}

// Where the bigger piece around `at` starts, or 0 when `at` is an ordinary piece.
fn start_of(at: usize) -> usize {
  if at % (LINED_UP * 2usize) != 0usize { return NONE }
  // What is in front of an ordinary piece belongs to the heap and can be read, unless the piece
  // starts a page: then the page before it may be anybody's, or nobody's.
  if at % PAGE == 0usize && !can_read(at - 16usize) { return NONE }
  let raw = peek64(at - 8usize) as usize
  if peek64(at - 16usize) == mark_of(raw, at) { raw } else { NONE }
}

fn is_power_of_two(n: usize) -> bool { n != 0usize && (n & (n - 1usize)) == 0usize }

pub fn phase_win_malloc(n: usize) -> *mut u8 { make(LINED_UP, n, 0u32) as *mut u8 }

pub fn phase_win_calloc(count: usize, size: usize) -> *mut u8 {
  if size != 0usize && count > BAD / size { return NONE as *mut u8 }
  make(LINED_UP, count * size, 8u32) as *mut u8
}

pub fn phase_win_aligned_alloc(align: usize, n: usize) -> *mut u8 {
  if !is_power_of_two(align) || align > 1073741824usize { return NONE as *mut u8 }
  make(align, n, 0u32) as *mut u8
}

pub fn phase_win_posix_memalign(out: *mut u8, align: usize, n: usize) -> i32 {
  if !is_power_of_two(align) || align < 8usize || align > 1073741824usize { return 22i32 }
  let at = make(align, n, 0u32)
  if at == NONE { return 12i32 }
  poke64(out as usize, at as u64)
  0i32
}

pub fn phase_win_free(p: *mut u8) {
  let at = p as usize
  if at == NONE { return }
  let raw = start_of(at)
  if raw == NONE { give(at); return }
  // An ordinary piece may start right here next, so the mark has to go.
  poke64(at - 16usize, 0u64)
  give(raw)
}

pub fn phase_win_realloc(p: *mut u8, n: usize) -> *mut u8 {
  let at = p as usize
  if at == NONE { return phase_win_malloc(n) }
  let raw = start_of(at)
  if raw == NONE { return HeapReAlloc(GetProcessHeap(), 0u32, p, n) }
  let fresh = make(LINED_UP, n, 0u32)
  if fresh == NONE { return NONE as *mut u8 }
  let old = HeapSize(GetProcessHeap(), 0u32, raw as *u8) - (at - raw)
  let _ = memcpy(fresh as *mut u8, at as *u8, if old < n { old } else { n })
  phase_win_free(p)
  fresh as *mut u8
}

// Text that is not the name of a file, letter for letter in UTF-16, however long it is. Fresh
// memory, or 0 when it isn't UTF-8 or there's no room.
fn wide_text(text: usize) -> usize {
  let n = text_len(text)
  if n > 1000000000usize { return NONE }
  let w = take((n + 1usize) * 2usize)
  if w == NONE { return NONE }
  if MultiByteToWideChar(UTF8, 8u32, text as *u8, -1i32, w as *mut u8, (n + 1usize) as i32) == 0i32 {
    give(w)
    return NONE
  }
  w
}

fn units(w: usize) -> usize {
  let mut n: usize = 0usize
  while peek16(w + n * 2usize) != 0usize { n += 1usize }
  n
}

// The name of a setting. It can't be empty or hold `=`, the same as on Linux.
fn wide_setting(name: usize) -> usize {
  if name == NONE || peek8(name) == 0u8 { return NONE }
  let mut i: usize = 0usize
  while peek8(name + i) != 0u8 {
    if peek8(name + i) == 61u8 { return NONE }
    i += 1usize
  }
  wide_text(name)
}

// Windows takes `report: final.txt` as a hidden side room of a file called `report`. Text put there
// looks lost, so such a name can't be used. The colon after a drive letter is fine.
fn has_side_room(w: usize) -> bool {
  let long = (peek16(w) == 92usize || peek16(w) == 47usize) && units(w) > 4usize && peek16(w + 4usize) == 63usize
  let drive: usize = if long { 5usize } else { 1usize }
  let mut i: usize = 0usize
  loop {
    let c = peek16(w + i * 2usize)
    if c == 0usize { return false }
    if c == 58usize && i != drive { return true }
    i += 1usize
  }
  false
}

// Names. `wide` gives fresh memory with the name in UTF-16, or 0; hand it back with `give`.

fn wide(name: usize) -> usize {
  if name == NONE || peek8(name) == 0u8 { return NONE }
  let w = take(WIDE)
  if w == NONE { return NONE }
  if text_is(name, "/dev/null") {
    poke16(w, 78usize); poke16(w + 2usize, 85usize); poke16(w + 4usize, 76usize)
    return w
  }
  // Windows has no /tmp. Programs that use it get the person's own folder for passing files.
  let mut from = name
  let mut at: usize = 0usize
  if peek8(name) == 47u8 && peek8(name + 1usize) == 116u8 && peek8(name + 2usize) == 109u8 && peek8(name + 3usize) == 112u8 {
    let after = peek8(name + 4usize)
    if after == 0u8 || after == 47u8 {
      at = GetTempPathW(32000u32, w as *mut u8) as usize
      from = name + (if after == 47u8 { 5usize } else { 4usize })
    }
  }
  if MultiByteToWideChar(UTF8, 8u32, from as *u8, -1i32, (w + at * 2usize) as *mut u8, 32768i32 - (at as i32)) == 0i32 || has_side_room(w) {
    give(w)
    return NONE
  }
  w
}

// Copies UTF-16 out as UTF-8 with a zero at the end. Gives the length, or -1 when it doesn't fit.
fn narrow(w: usize, units: i32, out: usize, room: usize) -> i64 {
  if room == 0usize { return -1i64 }
  if units == 0i32 { poke8(out, 0u8); return 0i64 }
  let cap: i32 = if room > 1073741824usize { 1073741824i32 } else { (room as i32) - 1i32 }
  let n = WideCharToMultiByte(UTF8, 0u32, w as *u8, units, out as *mut u8, cap, NONE as *u8, NONE as *mut u8)
  if n <= 0i32 { return -1i64 }
  poke8(out + (n as usize), 0u8)
  n as i64
}

fn forward_slashes(at: usize) {
  let mut i: usize = 0usize
  loop {
    let b = peek8(at + i)
    if b == 0u8 { break }
    if b == 92u8 { poke8(at + i, 47u8) }
    i += 1usize
  }
}

// The full name behind an open file, as UTF-8 in `out`. Windows puts \\?\ in front; that goes.
fn name_of(h: usize, out: usize, room: usize) -> i64 {
  let w = take(WIDE)
  if w == NONE { return -1i64 }
  let n = GetFinalPathNameByHandleW(h as *mut u8, w as *mut u8, 32767u32, 0u32) as usize
  let mut got: i64 = -1i64
  if n > 4usize && n < 32767usize {
    let mut from = w
    if peek16(w) == 92usize && peek16(w + 4usize) == 63usize {
      from = w + 8usize
      if peek16(w + 8usize) == 85usize && peek16(w + 10usize) == 78usize && peek16(w + 14usize) == 92usize {
        // \\?\UNC\server\share is \\server\share
        from = w + 12usize
        poke16(from, 92usize)
      }
    }
    got = narrow(from, -1i32, out, room)
    if got >= 0i64 { forward_slashes(out); got = text_len(out) as i64 }
  }
  give(w)
  got
}

fn file_of(fd: i32) -> usize {
  if fd == 0i32 { return GetStdHandle(-10i32) as usize }
  if fd == 1i32 { return GetStdHandle(-11i32) as usize }
  if fd == 2i32 { return GetStdHandle(-12i32) as usize }
  if fd < 0i32 { return BAD }
  fd as usize
}

fn number_of(h: usize) -> i32 {
  if h == NONE || h == BAD { return -1i32 }
  h as i32
}

fn on_console(h: usize) -> bool {
  let mut mode: [u32; 1] = [0u32]
  GetConsoleMode(h as *mut u8, &mut mode[0] as *mut u8) != 0i32
}

// Opening. `flags` are the Linux ones. `how`: 1 only if new, 2 always empty, 3 only if there,
// 4 make it if it isn't there, 5 empty it and only if there.
fn open_wide(w: usize, flags: i32, how: u32) -> i32 {
  let way = flags & 3i32
  let mut access: u32 = if way == 0i32 { 2147483648u32 } else if way == 1i32 { 1073741824u32 } else { 3221225472u32 }
  if (flags & 1024i32) != 0i32 {
    // Every write goes to the end: the right to add and not the right to write.
    access = (if way == 2i32 { 2147483648u32 } else { 0u32 }) | 4u32 | 1048576u32 | 256u32 | 128u32
  }
  let mut extra: u32 = FOLDERS_TOO | 128u32
  let no_follow = (flags & 131072i32) != 0i32
  if no_follow { extra = extra | NOT_THROUGH }
  let h = CreateFileW(w as *u8, access, SHARE_ALL, NONE as *u8, how, extra, NONE as *u8) as usize
  if h == BAD { return -1i32 }
  let want_folder = (flags & 65536i32) != 0i32
  if want_folder || no_follow || way != 0i32 {
    let mut info: [u32; 16] = [0u32; 16]
    if GetFileInformationByHandle(h as *mut u8, &mut info[0] as *mut u8) != 0i32 {
      let folder = (info[0] & IS_FOLDER) != 0u32
      if (want_folder && !folder) || (way != 0i32 && folder) || (no_follow && link_kind(h) != 0i32) {
        let _ = CloseHandle(h as *mut u8)
        return -1i32
      }
    }
  }
  number_of(h)
}

// What the program was started with, each word ending in a zero, the way /proc/self/cmdline has it.
fn open_command_line() -> i32 {
  let mut count: [i32; 1] = [0i32]
  let words = CommandLineToArgvW(GetCommandLineW(), &mut count[0] as *mut u8) as usize
  if words == NONE { return -1i32 }
  let all = take(NAME + 4096usize)
  let mut used: usize = 0usize
  let mut i: i32 = 0i32
  while i < count[0] && all != NONE {
    let n = narrow(peek64(words + (i as usize) * 8usize) as usize, -1i32, all + used, NAME + 4096usize - used)
    // The count takes in the zero, or is 0 for an empty word.
    if n < 0i64 { break }
    used += text_len(all + used) + 1usize
    i += 1i32
  }
  let _ = LocalFree(words as *mut u8)
  let mut r: [u64; 1] = [0u64]
  let mut w: [u64; 1] = [0u64]
  let mut put: [u32; 1] = [0u32]
  if all == NONE || CreatePipe(&mut r[0] as *mut u8, &mut w[0] as *mut u8, NONE as *u8, (used + 4096usize) as u32) == 0i32 {
    give(all)
    return -1i32
  }
  let _ = WriteFile(w[0] as usize as *mut u8, all as *u8, used as u32, &mut put[0] as *mut u8, NONE as *mut u8)
  let _ = CloseHandle(w[0] as usize as *mut u8)
  give(all)
  number_of(r[0] as usize)
}

pub fn phase_win_open(path: *u8, flags: i32) -> i32 {
  let name = path as usize
  if name == NONE { return -1i32 }
  if text_is(name, "/proc/self/cmdline") { return open_command_line() }
  let w = wide(name)
  if w == NONE { return -1i32 }
  let trunc = (flags & 512i32) != 0i32
  let make = (flags & 64i32) != 0i32
  let how: u32 = if make && (flags & 128i32) != 0i32 { 1u32 } else if make && trunc { 2u32 } else if make { 4u32 } else if trunc { 5u32 } else { 3u32 }
  let fd = open_wide(w, flags, how)
  give(w)
  fd
}

pub fn phase_win_creat(path: *u8, mode: i32) -> i32 {
  let _ = mode
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let fd = open_wide(w, 1i32, 2u32)
  give(w)
  fd
}

// The name a call means when it's given an open folder and a name inside it. Fresh memory or 0.
fn inside(dirfd: i32, name: usize) -> usize {
  if name == NONE { return NONE }
  let full = take(NAME * 2usize)
  if full == NONE { return NONE }
  let b = peek8(name)
  let mut at: usize = 0usize
  if dirfd != -100i32 && b != 47u8 && b != 92u8 && (b == 0u8 || peek8(name + 1usize) != 58u8) {
    let n = name_of(file_of(dirfd), full, NAME)
    if n <= 0i64 { give(full); return NONE }
    at = n as usize
    if peek8(full + at - 1usize) != 47u8 { poke8(full + at, 47u8); at += 1usize }
  }
  let n = text_len(name)
  if n >= NAME { give(full); return NONE }
  let _ = memcpy((full + at) as *mut u8, name as *u8, n + 1usize)
  full
}

pub fn phase_win_openat(dirfd: i32, path: *u8, flags: i32) -> i32 {
  let full = inside(dirfd, path as usize)
  if full == NONE { return -1i32 }
  let fd = phase_win_open(full as *u8, flags)
  give(full)
  fd
}

pub fn phase_win_close(fd: i32) -> i32 {
  if fd >= 0i32 && fd <= 2i32 { return 0i32 }
  if CloseHandle(file_of(fd) as *mut u8) != 0i32 { 0i32 } else { -1i32 }
}

// Typed input comes a line at a time in UTF-16 with \r\n at the end. What the program didn't take
// yet waits in `phase_win_typed`: where the next byte is, where they end, then the bytes.
fn read_typed(h: usize, out: usize, want: usize) -> i64 {
  let room = phase_win_typed() as usize
  if peek64(room) >= peek64(room + 8usize) {
    let mut line: [u16; 2048] = [0u16; 2048]
    let mut got: [u32; 1] = [0u32]
    if ReadConsoleW(h as *mut u8, &mut line[0] as *mut u8, 2047u32, &mut got[0] as *mut u8, NONE as *u8) == 0i32 {
      return -1i64
    }
    let mut n: usize = got[0] as usize
    // Ctrl+Z at the start of a line means there's no more.
    if n == 0usize || line[0] == 26u16 { return 0i64 }
    if n > 2047usize { n = 2047usize }
    if n >= 2usize && line[n - 1usize] == 10u16 && line[n - 2usize] == 13u16 {
      line[n - 2usize] = 10u16
      n -= 1usize
    }
    let bytes = narrow(&line[0] as *u8 as usize, n as i32, room + 16usize, 8192usize)
    if bytes < 0i64 { return -1i64 }
    poke64(room, 0u64)
    poke64(room + 8usize, bytes as u64)
  }
  let at = peek64(room) as usize
  let left = (peek64(room + 8usize) as usize) - at
  let n = if want < left { want } else { left }
  let _ = memcpy(out as *mut u8, (room + 16usize + at) as *u8, n)
  poke64(room, (at + n) as u64)
  n as i64
}

pub fn phase_win_read(fd: i32, buf: *mut u8, nbyte: usize) -> i64 {
  if nbyte == 0usize { return 0i64 }
  let h = file_of(fd)
  if fd == 0i32 && on_console(h) { return read_typed(h, buf as usize, nbyte) }
  let n: u32 = if nbyte > 1073741824usize { 1073741824u32 } else { nbyte as u32 }
  let mut got: [u32; 1] = [0u32]
  if ReadFile(h as *mut u8, buf, n, &mut got[0] as *mut u8, NONE as *mut u8) == 0i32 {
    // The other side closed the pipe, or the end of the file: both mean nothing more.
    let why = GetLastError()
    return if why == 109u32 || why == 38u32 { 0i64 } else { -1i64 }
  }
  got[0] as i64
}

pub fn phase_win_write(fd: i32, buf: *u8, nbyte: usize) -> i64 {
  if nbyte == 0usize { return 0i64 }
  let h = file_of(fd)
  let n: u32 = if nbyte > 1073741824usize { 1073741824u32 } else { nbyte as u32 }
  let mut put: [u32; 1] = [0u32]
  let mut ok: i32 = 0i32
  if fd <= 2i32 && on_console(h) {
    // The window shows bytes in its own old alphabet unless it's told they are UTF-8.
    let before = GetConsoleOutputCP()
    if before != UTF8 { let _ = SetConsoleOutputCP(UTF8) }
    ok = WriteFile(h as *mut u8, buf, n, &mut put[0] as *mut u8, NONE as *mut u8)
    if before != UTF8 { let _ = SetConsoleOutputCP(before) }
  } else {
    ok = WriteFile(h as *mut u8, buf, n, &mut put[0] as *mut u8, NONE as *mut u8)
  }
  if ok == 0i32 {
    let why = GetLastError()
    if why == 109u32 || why == 232u32 { ExitProcess(141u32) }
    return -1i64
  }
  put[0] as i64
}

// Reads or writes at a place and leaves the file where it was, as Linux does.
fn at_place(fd: i32, buf: usize, nbyte: usize, offset: i64, writing: bool) -> i64 {
  if offset < 0i64 { return -1i64 }
  let was = phase_win_lseek(fd, 0i64, 1i32)
  if was < 0i64 { return -1i64 }
  let h = file_of(fd)
  let n: u32 = if nbyte > 1073741824usize { 1073741824u32 } else { nbyte as u32 }
  let mut moved: [u32; 1] = [0u32]
  let mut where_to: [u64; 4] = [0u64; 4]
  where_to[2] = offset as u64
  let mut ok: i32 = 0i32
  if writing {
    ok = WriteFile(h as *mut u8, buf as *u8, n, &mut moved[0] as *mut u8, &mut where_to[0] as *mut u8)
  } else {
    ok = ReadFile(h as *mut u8, buf as *mut u8, n, &mut moved[0] as *mut u8, &mut where_to[0] as *mut u8)
  }
  let why = if ok == 0i32 { GetLastError() } else { 0u32 }
  let _ = phase_win_lseek(fd, was, 0i32)
  if ok == 0i32 { return if !writing && why == 38u32 { 0i64 } else { -1i64 } }
  moved[0] as i64
}

pub fn phase_win_pread(fd: i32, buf: *mut u8, nbyte: usize, offset: i64) -> i64 {
  at_place(fd, buf as usize, nbyte, offset, false)
}

pub fn phase_win_pwrite(fd: i32, buf: *u8, nbyte: usize, offset: i64) -> i64 {
  at_place(fd, buf as usize, nbyte, offset, true)
}

pub fn phase_win_lseek(fd: i32, offset: i64, whence: i32) -> i64 {
  let h = file_of(fd)
  if GetFileType(h as *mut u8) != 1u32 { return -1i64 }
  let mut now: [i64; 1] = [0i64]
  if SetFilePointerEx(h as *mut u8, offset, &mut now[0] as *mut u8, whence as u32) == 0i32 { return -1i64 }
  now[0]
}

pub fn phase_win_fsync(fd: i32) -> i32 {
  if FlushFileBuffers(file_of(fd) as *mut u8) != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_ftruncate(fd: i32, length: i64) -> i32 {
  let was = phase_win_lseek(fd, 0i64, 1i32)
  if was < 0i64 || phase_win_lseek(fd, length, 0i32) < 0i64 { return -1i32 }
  let ok = SetEndOfFile(file_of(fd) as *mut u8)
  let _ = phase_win_lseek(fd, was, 0i32)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_isatty(fd: i32) -> i32 {
  if on_console(file_of(fd)) { 1i32 } else { 0i32 }
}

pub fn phase_win___fcntl(fd: i32, cmd: i32, arg: i64) -> i32 {
  let _ = fd; let _ = cmd; let _ = arg
  -1i32
}

// Facts about files.

// 1 for a link to another name, 2 for a folder mounted elsewhere, 0 for anything else. Files kept
// online by OneDrive have such a mark too and are ordinary files.
fn link_kind(h: usize) -> i32 {
  let mut mark: [u32; 2] = [0u32; 2]
  if GetFileInformationByHandleEx(h as *mut u8, 9i32, &mut mark[0] as *mut u8, 8u32) == 0i32 { return 0i32 }
  if (mark[0] & IS_REPARSE) == 0u32 { return 0i32 }
  if mark[1] == 2684354572u32 { return 1i32 }
  if mark[1] == 2684354563u32 { return 2i32 }
  0i32
}

fn poke_time(at: usize, ticks: u64) {
  let t = (ticks as i64) - TICKS_TO_1970
  let mut sec = t / 10000000i64
  let mut part = t % 10000000i64
  if part < 0i64 { part += 10000000i64; sec -= 1i64 }
  poke64(at, sec as u64)
  poke64(at + 8usize, (part * 100i64) as u64)
}

fn both(low: u32, high: u32) -> u64 { ((high as u64) << 32u64) | (low as u64) }

fn runs(name: usize) -> bool {
  if name == NONE { return false }
  let n = text_len(name)
  if n < 4usize || peek8(name + n - 4usize) != 46u8 { return false }
  let a = peek8(name + n - 3usize) | 32u8
  let b = peek8(name + n - 2usize) | 32u8
  let c = peek8(name + n - 1usize) | 32u8
  (a == 101u8 && b == 120u8 && c == 101u8) || (a == 98u8 && b == 97u8 && c == 116u8) || (a == 99u8 && b == 109u8 && c == 100u8)
}

// Fills the 144 bytes that Linux on Intel uses.
fn facts(h: usize, name: usize, out: usize) -> i32 {
  let mut i: usize = 0usize
  while i < 144usize { poke64(out + i, 0u64); i += 8usize }
  poke64(out + 16usize, 1u64)
  poke64(out + 56usize, 4096u64)
  let kind = GetFileType(h as *mut u8)
  if kind == 2u32 { poke32(out + 24usize, 8592u32); return 0i32 }     // a window or NUL
  if kind == 3u32 { poke32(out + 24usize, 4480u32); return 0i32 }     // a pipe
  let mut info: [u32; 16] = [0u32; 16]
  if GetFileInformationByHandle(h as *mut u8, &mut info[0] as *mut u8) == 0i32 { return -1i32 }
  let size = both(info[9], info[8])
  let mut mode: u32 = 0u32
  if (info[0] & IS_REPARSE) != 0u32 && link_kind(h) != 0i32 {
    mode = 41471u32
  } else if (info[0] & IS_FOLDER) != 0u32 {
    mode = 16877u32
  } else {
    mode = if runs(name) { 33261u32 } else { 33188u32 }
    if (info[0] & IS_READONLY) != 0u32 { mode = mode & 4294967149u32 }
  }
  poke64(out, info[7] as u64)
  poke64(out + 8usize, both(info[12], info[11]))
  poke64(out + 16usize, info[10] as u64)
  poke32(out + 24usize, mode)
  poke64(out + 48usize, size)
  poke64(out + 64usize, (size + 511u64) / 512u64)
  poke_time(out + 72usize, both(info[3], info[4]))
  poke_time(out + 88usize, both(info[5], info[6]))
  poke_time(out + 104usize, both(info[5], info[6]))
  0i32
}

fn facts_by_name(name: usize, out: usize, through: bool) -> i32 {
  let w = wide(name)
  if w == NONE { return -1i32 }
  let flags = if through { FOLDERS_TOO } else { FOLDERS_TOO | NOT_THROUGH }
  let h = CreateFileW(w as *u8, 128u32, SHARE_ALL, NONE as *u8, 3u32, flags, NONE as *u8) as usize
  give(w)
  if h == BAD { return -1i32 }
  let mut rc = facts(h, name, out)
  // "file.txt/" is not a file.
  let last = peek8(name + text_len(name) - 1usize)
  if rc == 0i32 && (last == 47u8 || last == 92u8) && (peek32(out + 24usize) & 61440u32) != 16384u32 { rc = -1i32 }
  let _ = CloseHandle(h as *mut u8)
  rc
}

pub fn phase_win_stat(path: *u8, buf: *mut u8) -> i32 { facts_by_name(path as usize, buf as usize, true) }
pub fn phase_win_lstat(path: *u8, buf: *mut u8) -> i32 { facts_by_name(path as usize, buf as usize, false) }
pub fn phase_win_fstat(fd: i32, buf: *mut u8) -> i32 { facts(file_of(fd), NONE, buf as usize) }

pub fn phase_win_access(path: *u8, mode: i32) -> i32 {
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let a = GetFileAttributesW(w as *u8)
  give(w)
  if a == NO_FILE { return -1i32 }
  if (mode & 2i32) != 0i32 && (a & IS_READONLY) != 0u32 && (a & IS_FOLDER) == 0u32 { return -1i32 }
  if (mode & 1i32) != 0i32 && (a & IS_FOLDER) == 0u32 && !runs(path as usize) { return -1i32 }
  0i32
}

// Windows keeps one permission that Linux has too: whether a file may be written.
pub fn phase_win_chmod(path: *u8, mode: u32) -> i32 {
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let a = GetFileAttributesW(w as *u8)
  let mut ok: i32 = 0i32
  if a != NO_FILE {
    let mut b = a & 4294967294u32
    if (mode & 128u32) == 0u32 && (a & IS_FOLDER) == 0u32 { b = b | IS_READONLY }
    ok = if b == a { 1i32 } else { SetFileAttributesW(w as *u8, if b == 0u32 { 128u32 } else { b }) }
  }
  give(w)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_fchmodat(dirfd: i32, path: *u8, mode: u32, flag: i32) -> i32 {
  let _ = flag
  let full = inside(dirfd, path as usize)
  if full == NONE { return -1i32 }
  let rc = phase_win_chmod(full as *u8, mode)
  give(full)
  rc
}

pub fn phase_win_fchmod(fd: i32, mode: u32) -> i32 {
  let full = take(NAME)
  if full == NONE { return -1i32 }
  let rc = if name_of(file_of(fd), full, NAME) > 0i64 { phase_win_chmod(full as *u8, mode) } else { -1i32 }
  give(full)
  rc
}

fn set_times(h: usize, times: usize) -> i32 {
  let mut now: [u64; 1] = [0u64]
  GetSystemTimePreciseAsFileTime(&mut now[0] as *mut u8)
  let mut t: [u64; 2] = [now[0], now[0]]
  let mut i: usize = 0usize
  while i < 2usize && times != NONE {
    let sec = peek64(times + i * 16usize) as i64
    let nsec = peek64(times + i * 16usize + 8usize) as i64
    if nsec == 1073741822i64 { t[i] = 0u64 } // leave it: Windows leaves a time of 0 alone
    else if nsec != 1073741823i64 { t[i] = (sec * 10000000i64 + nsec / 100i64 + TICKS_TO_1970) as u64 }
    i += 1usize
  }
  if SetFileTime(h as *mut u8, NONE as *u8, &t[0] as *u8, &t[1] as *u8) != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_futimens(fd: i32, times: *u8) -> i32 { set_times(file_of(fd), times as usize) }

pub fn phase_win_utimensat(dirfd: i32, path: *u8, times: *u8, flag: i32) -> i32 {
  let full = inside(dirfd, path as usize)
  let w = wide(full)
  give(full)
  if w == NONE { return -1i32 }
  let flags = if (flag & 256i32) != 0i32 { FOLDERS_TOO | NOT_THROUGH } else { FOLDERS_TOO }
  let h = CreateFileW(w as *u8, 256u32, SHARE_ALL, NONE as *u8, 3u32, flags, NONE as *u8) as usize
  give(w)
  if h == BAD { return -1i32 }
  let rc = set_times(h, times as usize)
  let _ = CloseHandle(h as *mut u8)
  rc
}

// Names coming and going.

pub fn phase_win_unlink(path: *u8) -> i32 {
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let a = GetFileAttributesW(w as *u8)
  let mut ok: i32 = 0i32
  if a != NO_FILE && (a & IS_FOLDER) != 0u32 {
    // A link to a folder is a folder to Windows. A real folder is for rmdir.
    if (a & IS_REPARSE) != 0u32 { ok = RemoveDirectoryW(w as *u8) }
  } else if a != NO_FILE {
    ok = DeleteFileW(w as *u8)
    if ok == 0i32 && (a & IS_READONLY) != 0u32 && SetFileAttributesW(w as *u8, 128u32) != 0i32 {
      ok = DeleteFileW(w as *u8)
      if ok == 0i32 { let _ = SetFileAttributesW(w as *u8, a) }
    }
  }
  give(w)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_mkdir(path: *u8, mode: u32) -> i32 {
  let _ = mode
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let ok = CreateDirectoryW(w as *u8, NONE as *u8)
  give(w)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_rmdir(path: *u8) -> i32 {
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let a = GetFileAttributesW(w as *u8)
  let ok = if a == NO_FILE || (a & IS_REPARSE) != 0u32 { 0i32 } else { RemoveDirectoryW(w as *u8) }
  give(w)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_rename(oldpath: *u8, newpath: *u8) -> i32 {
  let a = wide(oldpath as usize)
  let b = wide(newpath as usize)
  let ok = if a == NONE || b == NONE { 0i32 } else { MoveFileExW(a as *u8, b as *u8, 1u32) }
  give(a)
  give(b)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_link(oldpath: *u8, newpath: *u8) -> i32 {
  let a = wide(oldpath as usize)
  let b = wide(newpath as usize)
  let ok = if a == NONE || b == NONE { 0i32 } else { CreateHardLinkW(b as *u8, a as *u8, NONE as *u8) }
  give(a)
  give(b)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

// What `target` is, looked at from the folder that the link `link` is in, the way the link will.
fn attributes_from(link: usize, target: usize) -> u32 {
  let first = peek16(target)
  if first == 92usize || peek16(target + 2usize) == 58usize { return GetFileAttributesW(target as *u8) }
  let mut keep: usize = 0usize
  let n = units(link)
  let mut i: usize = 0usize
  while i < n {
    let c = peek16(link + i * 2usize)
    if c == 92usize || c == 47usize || (c == 58usize && i == 1usize) { keep = i + 1usize }
    i += 1usize
  }
  let more = units(target) + 1usize
  let full = take((keep + more) * 2usize)
  if full == NONE { return NO_FILE }
  let _ = memcpy(full as *mut u8, link as *u8, keep * 2usize)
  let _ = memcpy((full + keep * 2usize) as *mut u8, target as *u8, more * 2usize)
  let there = GetFileAttributesW(full as *u8)
  give(full)
  there
}

pub fn phase_win_symlink(target: *u8, linkpath: *u8) -> i32 {
  let a = wide(target as usize)
  let b = wide(linkpath as usize)
  let mut ok: u8 = 0u8
  if a != NONE && b != NONE {
    // Windows wants its own slash inside a link, and to be told when it leads to a folder.
    let mut i: usize = 0usize
    while peek16(a + i) != 0usize {
      if peek16(a + i) == 47usize { poke16(a + i, 92usize) }
      i += 2usize
    }
    let there = attributes_from(b, a)
    let folder: u32 = if there != NO_FILE && (there & IS_FOLDER) != 0u32 { 1u32 } else { 0u32 }
    ok = CreateSymbolicLinkW(b as *u8, a as *u8, folder | 2u32)
  }
  give(a)
  give(b)
  if ok != 0u8 { 0i32 } else { -1i32 }
}

pub fn phase_win_readlink(path: *u8, buf: *mut u8, bufsiz: usize) -> i64 {
  let w = wide(path as usize)
  if w == NONE { return -1i64 }
  let h = CreateFileW(w as *u8, 128u32, SHARE_ALL, NONE as *u8, 3u32, FOLDERS_TOO | NOT_THROUGH, NONE as *u8) as usize
  give(w)
  if h == BAD { return -1i64 }
  let kind = link_kind(h)
  let raw = take(16384usize)
  let out = take(NAME)
  let mut got: [u32; 1] = [0u32]
  let mut n: i64 = -1i64
  if kind != 0i32 && raw != NONE && out != NONE && DeviceIoControl(h as *mut u8, 589992u32, NONE as *u8, 0u32, raw as *mut u8, 16384u32, &mut got[0] as *mut u8, NONE as *mut u8) != 0i32 {
    let names = raw + (if kind == 1i32 { 20usize } else { 16usize })
    let off = peek16(raw + 12usize)
    let bytes = peek16(raw + 14usize)
    if off + bytes <= 16000usize { n = narrow(names + off, (bytes / 2usize) as i32, out, NAME) }
    if n >= 0i64 {
      forward_slashes(out)
      if (n as usize) > bufsiz { n = bufsiz as i64 }
      let _ = memcpy(buf, out as *u8, n as usize)
    }
  }
  give(raw)
  give(out)
  let _ = CloseHandle(h as *mut u8)
  n
}

pub fn phase_win_chdir(path: *u8) -> i32 {
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let ok = SetCurrentDirectoryW(w as *u8)
  give(w)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_realpath(path: *u8, resolved_path: *mut u8) -> *mut u8 {
  let w = wide(path as usize)
  if w == NONE { return NONE as *mut u8 }
  let h = CreateFileW(w as *u8, 128u32, SHARE_ALL, NONE as *u8, 3u32, FOLDERS_TOO, NONE as *u8) as usize
  give(w)
  if h == BAD { return NONE as *mut u8 }
  let n = name_of(h, resolved_path as usize, 4096usize)
  let _ = CloseHandle(h as *mut u8)
  if n < 0i64 { NONE as *mut u8 } else { resolved_path }
}

pub fn phase_win_getcwd(buf: *mut u8, size: usize) -> *mut u8 {
  let dot: [u8; 2] = [46u8, 0u8]
  let full = take(4096usize)
  if full == NONE { return NONE as *mut u8 }
  let mut out: usize = NONE
  if (phase_win_realpath(&dot[0] as *u8, full as *mut u8) as usize) != NONE {
    let n = text_len(full)
    if n < size { let _ = memcpy(buf, full as *u8, n + 1usize); out = buf as usize }
  }
  give(full)
  out as *mut u8
}

// Puts letters and digits nobody can guess over the last six X.
fn fresh_name(name: usize) -> bool {
  let n = text_len(name)
  if n < 6usize { return false }
  let mut dice: [u8; 6] = [0u8; 6]
  if SystemFunction036(&mut dice[0] as *mut u8, 6u32) == 0u8 { return false }
  let mut i: usize = 0usize
  while i < 6usize {
    let d = dice[i] % 36u8
    poke8(name + n - 6usize + i, if d < 10u8 { 48u8 + d } else { 87u8 + d })
    i += 1usize
  }
  true
}

pub fn phase_win_mkstemp(template: *mut u8) -> i32 {
  let mut go: usize = 0usize
  while go < 100usize {
    if !fresh_name(template as usize) { return -1i32 }
    let w = wide(template as usize)
    if w == NONE { return -1i32 }
    let fd = open_wide(w, 2i32, 1u32)
    let why = GetLastError()
    give(w)
    if fd >= 0i32 { return fd }
    if why != 80u32 && why != 183u32 { return -1i32 }
    go += 1usize
  }
  -1i32
}

pub fn phase_win_mkdtemp(template: *mut u8) -> *mut u8 {
  let mut go: usize = 0usize
  while go < 100usize {
    if !fresh_name(template as usize) { return NONE as *mut u8 }
    if phase_win_mkdir(template as *u8, 448u32) == 0i32 { return template }
    if GetLastError() != 183u32 { return NONE as *mut u8 }
    go += 1usize
  }
  NONE as *mut u8
}

pub fn phase_win_statfs(path: *u8, buf: *mut u8) -> i32 {
  let w = wide(path as usize)
  if w == NONE { return -1i32 }
  let mut s: [u64; 3] = [0u64; 3]
  let ok = GetDiskFreeSpaceExW(w as *u8, &mut s[0] as *mut u8, &mut s[1] as *mut u8, &mut s[2] as *mut u8)
  give(w)
  if ok == 0i32 { return -1i32 }
  let out = buf as usize
  let mut i: usize = 0usize
  while i < 120usize { poke64(out + i, 0u64); i += 8usize }
  poke64(out + 8usize, 4096u64)
  poke64(out + 16usize, s[1] / 4096u64)
  poke64(out + 24usize, s[2] / 4096u64)
  poke64(out + 32usize, s[0] / 4096u64)
  0i32
}

// Folders. An open folder is a block of memory: the search handle, whether the entry already found
// is still waiting, the entry as Linux lays it out, then the entry as Windows does.
const DIR_WAITING: usize = 8usize
const DIR_ENTRY: usize = 16usize
const DIR_FOUND: usize = 1024usize

pub fn phase_win_opendir(path: *u8) -> *mut u8 {
  let name = path as usize
  if name == NONE || peek8(name) == 0u8 { return NONE as *mut u8 }
  let n = text_len(name)
  let all = take(n + 3usize)
  let d = take(2048usize)
  if all == NONE || d == NONE { return NONE as *mut u8 }
  let _ = memcpy(all as *mut u8, name as *u8, n)
  let last = peek8(name + n - 1usize)
  let mut at = n
  if last != 47u8 && last != 92u8 && last != 58u8 { poke8(all + at, 47u8); at += 1usize }
  poke8(all + at, 42u8)
  let w = wide(all)
  give(all)
  let h = if w == NONE { BAD } else { FindFirstFileW(w as *u8, (d + DIR_FOUND) as *mut u8) as usize }
  // An empty drive has no entries at all, not even "." and "..".
  let empty = h == BAD && w != NONE && GetLastError() == 2u32
  give(w)
  if h == BAD && !empty { give(d); return NONE as *mut u8 }
  poke64(d, h as u64)
  poke64(d + DIR_WAITING, if empty { 0u64 } else { 1u64 })
  d as *mut u8
}

pub fn phase_win_fdopendir(fd: i32) -> *mut u8 {
  let full = take(NAME)
  if full == NONE { return NONE as *mut u8 }
  let d = if name_of(file_of(fd), full, NAME) > 0i64 { phase_win_opendir(full as *u8) as usize } else { NONE }
  give(full)
  if d != NONE { let _ = phase_win_close(fd) }
  d as *mut u8
}

pub fn phase_win_readdir(dir: *mut u8) -> *mut u8 {
  let d = dir as usize
  if d == NONE || (peek64(d) as usize) == BAD { return NONE as *mut u8 }
  if peek64(d + DIR_WAITING) == 1u64 {
    poke64(d + DIR_WAITING, 0u64)
  } else if FindNextFileW(peek64(d) as usize as *mut u8, (d + DIR_FOUND) as *mut u8) == 0i32 {
    return NONE as *mut u8
  }
  let f = d + DIR_FOUND
  let attrs = peek32(f)
  let mark = peek32(f + 36usize)
  let e = d + DIR_ENTRY
  let n = narrow(f + 44usize, -1i32, e + 19usize, 900usize)
  if n < 0i64 { return phase_win_readdir(dir) }
  poke64(e, 1u64)
  poke16(e + 16usize, 24usize + text_len(e + 19usize))
  let link = (attrs & IS_REPARSE) != 0u32 && (mark == 2684354572u32 || mark == 2684354563u32)
  poke8(e + 18usize, if link { 10u8 } else if (attrs & IS_FOLDER) != 0u32 { 4u8 } else { 8u8 })
  e as *mut u8
}

pub fn phase_win_closedir(dir: *mut u8) -> i32 {
  let d = dir as usize
  if d == NONE { return -1i32 }
  if (peek64(d) as usize) != BAD { let _ = FindClose(peek64(d) as usize as *mut u8) }
  give(d)
  0i32
}

// The machine and the time.

pub fn phase_win_sysconf(name: i32) -> i64 {
  if name == 84i32 || name == 83i32 { return GetActiveProcessorCount(65535u32) as i64 }
  if name == 30i32 { return 4096i64 }
  if name == 190i32 { return 64i64 }
  -1i64
}

pub fn phase_win_getpagesize() -> i32 { 4096i32 }

// A file seen as memory, or fresh zeroed memory when no file is given. Gives -1 when it can't.
pub fn phase_win_mmap(at: *mut u8, n: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8 {
  let _ = at
  let writes = (prot & 2i32) != 0i32
  let mut got: usize = NONE
  if fd < 0i32 {
    got = VirtualAlloc(NONE as *mut u8, n, 12288u32, 4u32) as usize
  } else if n > 0usize && offset >= 0i64 {
    let shared = (flags & 1i32) != 0i32
    let protect: u32 = if !writes { 2u32 } else if shared { 4u32 } else { 8u32 }
    let access: u32 = if !writes { 4u32 } else if shared { 2u32 } else { 1u32 }
    let m = CreateFileMappingW(file_of(fd) as *mut u8, NONE as *u8, protect, 0u32, 0u32, NONE as *u8)
    if (m as usize) != NONE {
      let from = offset as u64
      got = MapViewOfFile(m, access, (from >> 32u64) as u32, (from & 4294967295u64) as u32, n) as usize
      // The memory keeps the file for as long as it's there.
      let _ = CloseHandle(m)
    }
  }
  if got == NONE { BAD as *mut u8 } else { got as *mut u8 }
}

pub fn phase_win_munmap(at: *mut u8, n: usize) -> i32 {
  let _ = n
  if UnmapViewOfFile(at) != 0i32 || VirtualFree(at, 0usize, 32768u32) != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_madvise(at: *mut u8, n: usize, how: i32) -> i32 {
  let _ = at; let _ = n; let _ = how
  0i32
}

pub fn phase_win_getpid() -> i32 { GetCurrentProcessId() as i32 }

pub fn phase_win__exit(status: i32) { ExitProcess((status & 255i32) as u32) }

pub fn phase_win_clock_gettime(clk_id: i32, tp: *mut u8) -> i32 {
  let out = tp as usize
  if clk_id == 0i32 {
    let mut now: [u64; 1] = [0u64]
    GetSystemTimePreciseAsFileTime(&mut now[0] as *mut u8)
    poke_time(out, now[0])
    return 0i32
  }
  if clk_id == 3i32 {
    let mut t: [u64; 4] = [0u64; 4]
    if GetThreadTimes(GetCurrentThread(), &mut t[0] as *mut u8, &mut t[1] as *mut u8, &mut t[2] as *mut u8, &mut t[3] as *mut u8) == 0i32 { return -1i32 }
    let used = t[2] + t[3]
    poke64(out, used / 10000000u64)
    poke64(out + 8usize, (used % 10000000u64) * 100u64)
    return 0i32
  }
  let mut c: [u64; 1] = [0u64]
  let mut f: [u64; 1] = [0u64]
  let _ = QueryPerformanceCounter(&mut c[0] as *mut u8)
  let _ = QueryPerformanceFrequency(&mut f[0] as *mut u8)
  if f[0] == 0u64 { return -1i32 }
  poke64(out, c[0] / f[0])
  poke64(out + 8usize, (c[0] % f[0]) * 1000000000u64 / f[0])
  0i32
}

pub fn phase_win_time(tloc: *mut u8) -> i64 {
  let mut now: [u64; 1] = [0u64]
  GetSystemTimePreciseAsFileTime(&mut now[0] as *mut u8)
  let sec = ((now[0] as i64) - TICKS_TO_1970) / 10000000i64
  if (tloc as usize) != NONE { poke64(tloc as usize, sec as u64) }
  sec
}

fn wait_ns(ns: u64) {
  let mut ms = (ns + 999999u64) / 1000000u64
  while ms > 0u64 {
    let part: u64 = if ms > 1000000000u64 { 1000000000u64 } else { ms }
    Sleep(part as u32)
    ms -= part
  }
}

pub fn phase_win_usleep(usec: u32) -> i32 { wait_ns((usec as u64) * 1000u64); 0i32 }

pub fn phase_win_nanosleep(req: *u8, rem: *mut u8) -> i32 {
  let _ = rem
  let at = req as usize
  let sec = peek64(at) as i64
  let nsec = peek64(at + 8usize) as i64
  if sec < 0i64 || nsec < 0i64 || nsec >= 1000000000i64 { return -1i32 }
  if sec > 0i64 { wait_ns((if sec > 1000000000i64 { 1000000000i64 } else { sec }) as u64 * 1000000000u64) }
  wait_ns(nsec as u64)
  0i32
}

// Fills the 56 bytes of a Linux `struct tm`, summer time and distance from UTC included.
pub fn phase_win_localtime_r(clock: *u8, result: *mut u8) -> *mut u8 {
  let out = result as usize
  let t = peek64(clock as usize) as i64
  let ft: [u64; 1] = [(t * 10000000i64 + TICKS_TO_1970) as u64]
  let mut utc: [u16; 8] = [0u16; 8]
  let mut here: [u16; 8] = [0u16; 8]
  let mut zone: [u32; 43] = [0u32; 43]
  if FileTimeToSystemTime(&ft[0] as *u8, &mut utc[0] as *mut u8) == 0i32 { return NONE as *mut u8 }
  let _ = GetTimeZoneInformationForYear(utc[0] as u32, NONE as *u8, &mut zone[0] as *mut u8)
  if SystemTimeToTzSpecificLocalTime(&zone[0] as *u8, &utc[0] as *u8, &mut here[0] as *mut u8) == 0i32 { return NONE as *mut u8 }
  let mut back: [u64; 1] = [0u64]
  let _ = SystemTimeToFileTime(&here[0] as *u8, &mut back[0] as *mut u8)
  let ahead = (((back[0] as i64) - (ft[0] as i64)) + 5000000i64) / 10000000i64
  let year = here[0] as i64
  let leap = (year % 4i64 == 0i64 && year % 100i64 != 0i64) || year % 400i64 == 0i64
  let before: [u32; 13] = [0u32, 0u32, 31u32, 59u32, 90u32, 120u32, 151u32, 181u32, 212u32, 243u32, 273u32, 304u32, 334u32]
  let month = here[1] as usize
  let mut day_of_year = (here[3] as u32) - 1u32
  if month < 13usize { day_of_year += before[month] }
  if leap && month > 2usize { day_of_year += 1u32 }
  poke32(out, here[6] as u32)
  poke32(out + 4usize, here[5] as u32)
  poke32(out + 8usize, here[4] as u32)
  poke32(out + 12usize, here[3] as u32)
  poke32(out + 16usize, (here[1] as u32) - 1u32)
  poke32(out + 20usize, (year - 1900i64) as u32)
  poke32(out + 24usize, here[2] as u32)
  poke32(out + 28usize, day_of_year)
  // The zone's first number is its usual distance from UTC in minutes, west counted up.
  let usual = ((zone[0] as i32) as i64) * -60i64
  poke32(out + 32usize, if ahead != usual { 1u32 } else { 0u32 })
  poke32(out + 36usize, 0u32)
  poke64(out + 40usize, ahead as u64)
  poke64(out + 48usize, 0u64)
  result
}

// Settings (environment variables), chance and names.

pub fn phase_win_getenv(name: *u8) -> *u8 {
  let w = wide_setting(name as usize)
  if w == NONE { return NONE as *u8 }
  let n = GetEnvironmentVariableW(w as *u8, NONE as *mut u8, 0u32)
  if n == 0u32 {
    give(w)
    // Windows calls the home folder by another name.
    if text_is(name as usize, "HOME") {
      let other: [u8; 12] = [85u8, 83u8, 69u8, 82u8, 80u8, 82u8, 79u8, 70u8, 73u8, 76u8, 69u8, 0u8]
      return phase_win_getenv(&other[0] as *u8)
    }
    return NONE as *u8
  }
  let v = take((n as usize) * 2usize + 2usize)
  let out = take((n as usize) * 3usize + 1usize)
  if v == NONE || out == NONE { give(w); return NONE as *u8 }
  let _ = GetEnvironmentVariableW(w as *u8, v as *mut u8, n)
  give(w)
  let got = narrow(v, -1i32, out, (n as usize) * 3usize + 1usize)
  give(v)
  // The program may keep looking at it, so this memory stays.
  if got < 0i64 { NONE as *u8 } else { out as *u8 }
}

pub fn phase_win_setenv(name: *u8, value: *u8, overwrite: i32) -> i32 {
  let w = wide_setting(name as usize)
  if w == NONE { return -1i32 }
  let mut ok: i32 = 1i32
  if overwrite != 0i32 || GetEnvironmentVariableW(w as *u8, NONE as *mut u8, 0u32) == 0u32 {
    let v = wide_text(value as usize)
    // Windows keeps 32766 letters at most, and doesn't always say so when it drops the rest.
    ok = if v == NONE || units(v) > 32766usize { 0i32 } else { SetEnvironmentVariableW(w as *u8, v as *u8) }
    give(v)
  }
  give(w)
  if ok != 0i32 { 0i32 } else { -1i32 }
}

pub fn phase_win_unsetenv(name: *u8) -> i32 {
  let w = wide_setting(name as usize)
  if w == NONE { return -1i32 }
  let _ = SetEnvironmentVariableW(w as *u8, NONE as *u8)
  give(w)
  0i32
}

pub fn phase_win_arc4random_buf(buf: *mut u8, nbytes: usize) {
  let mut at: usize = 0usize
  while at < nbytes {
    let left = nbytes - at
    let n: usize = if left > 1048576usize { 1048576usize } else { left }
    if SystemFunction036(((buf as usize) + at) as *mut u8, n as u32) == 0u8 { ExitProcess(134u32) }
    at += n
  }
}

pub fn phase_win_gethostname(name: *mut u8, namelen: usize) -> i32 {
  let mut w: [u16; 256] = [0u16; 256]
  let mut n: [u32; 1] = [256u32]
  if GetComputerNameExW(1i32, &mut w[0] as *mut u8, &mut n[0] as *mut u8) == 0i32 { return -1i32 }
  if narrow(&w[0] as *u8 as usize, -1i32, name as usize, namelen) < 0i64 { -1i32 } else { 0i32 }
}

fn put_text(at: usize, s: str) {
  let mut i: usize = 0usize
  while i < s.len { poke8(at + i, str_byte(s, i)); i += 1usize }
  poke8(at + i, 0u8)
}

pub fn phase_win_uname(buf: *mut u8) -> i32 {
  let out = buf as usize
  let mut i: usize = 0usize
  while i < 390usize { poke8(out + i, 0u8); i += 1usize }
  put_text(out, "Windows")
  let _ = phase_win_gethostname((out + 65usize) as *mut u8, 65usize)
  put_text(out + 260usize, "x86_64")
  0i32
}

// Windows has no numbered users or groups.
pub fn phase_win_getpwuid(uid: u32) -> *u8 { let _ = uid; NONE as *u8 }
pub fn phase_win_getgrgid(gid: u32) -> *u8 { let _ = gid; NONE as *u8 }

// Only a Mac keeps a program's words here. The runtime never asks for them on Windows, but the
// question is in its text.
pub fn phase_win__NSGetArgc() -> *u8 { NONE as *u8 }
pub fn phase_win__NSGetArgv() -> *u8 { NONE as *u8 }
