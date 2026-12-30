//! `phasec fmt --write` on real files: it tidies them in place, and a file it can't tidy is not touched.

use std::path::Path;
use std::process::Command;

fn fmt(file: &Path) -> (bool, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_phasec")).args(["fmt", "--write"]).arg(file).output().unwrap();
    (done.status.success(), String::from_utf8_lossy(&done.stderr).into_owned())
}

#[test]
fn a_file_it_cant_tidy_is_not_touched() {
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, &[u8]); 5] = [
        ("latin.ph", b"let a = \"caf\xe9\"\n"),
        ("utf16.ph", b"\xff\xfel\0"),
        ("comment.ph", b"let   a = 1 /* un"),
        ("text.ph", b"let   a = \"x\ny"),
        ("half.ph", b"fn f( {\n"),
    ];
    for (name, bytes) in cases {
        let file = dir.path().join(name);
        std::fs::write(&file, bytes).unwrap();
        let (ok, why) = fmt(&file);
        assert!(!ok && !why.is_empty(), "{name} should be an error");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "{name} changed");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), cases.len(), "something was left behind");
}

/// Notepad puts a mark in front and ends lines its own way. Both are the file's own and stay.
#[test]
fn a_file_from_notepad_keeps_its_mark_and_line_ends() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("mark.ph");
    std::fs::write(&file, b"\xef\xbb\xbflet   a = 1\r\n").unwrap();
    assert!(fmt(&file).0);
    assert_eq!(std::fs::read(&file).unwrap(), b"\xef\xbb\xbflet a = 1\r\n");
}

#[test]
fn a_tidy_file_is_not_written_again() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.ph");
    std::fs::write(&file, "let a = 1\n").unwrap();
    let before = std::fs::metadata(&file).unwrap().modified().unwrap();
    assert!(fmt(&file).0);
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), before);
}

#[cfg(unix)]
#[test]
fn links_and_permissions_stay() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let (file, link) = (dir.path().join("real.ph"), dir.path().join("link.ph"));
    std::fs::write(&file, "let   a=1\r\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    symlink("real.ph", &link).unwrap();
    assert!(fmt(&link).0);
    assert_eq!(std::fs::read(&file).unwrap(), b"let a = 1\r\n");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    // One that may only be read is an error.
    std::fs::write(&file, "let   a=2\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(!fmt(&file).0);
    assert_eq!(std::fs::read(&file).unwrap(), b"let   a=2\n");
}
