use super::*;
use std::cell::Cell;
use std::fs;

thread_local! {
    /// Makes this thread's rotations fail, as a reader that holds the file
    /// without delete sharing would on Windows.
    pub static FAIL_ROTATION: Cell<bool> = Cell::new(false);
}

fn temp_dir(name: &str) -> PathBuf {
    tests_dir(name)
}

/// A JSON line of `len` bytes with its line break.
fn line(n: usize, len: usize) -> String {
    let head = format!("{{\"n\":{},\"p\":\"", n);
    let body = "x".repeat(len - 1 - head.len() - 2);
    format!("{}{}\"}}", head, body)
}

fn lines_of(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn rotated(path: &Path, n: usize) -> PathBuf {
    path.with_file_name(rotated_name(n))
}

#[test]
fn rotates_at_the_limit_and_keeps_three_files() {
    let dir = temp_dir("rotate");
    let mut sink = FileSink::new(dir.clone()).with_limits(1000, 100_000, Duration::ZERO);
    let path = sink.path();
    // 100-byte lines: the file reaches 1000 bytes after ten of them and
    // rotates before the eleventh
    for n in 0..10 {
        assert_eq!(sink.append(&[line(n, 100)]).unwrap().written, 1);
    }
    assert_eq!(fs::metadata(&path).unwrap().len(), 1000);
    assert!(!rotated(&path, 1).exists());
    sink.append(&[line(10, 100)]).unwrap();
    assert_eq!(lines_of(&path).len(), 1);
    assert_eq!(lines_of(&rotated(&path, 1)).len(), 10);
    for n in 11..40 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(rotated(&path, 2).exists());
    assert!(!rotated(&path, 3).exists());
    assert!(lines_of(&path).last().unwrap().starts_with("{\"n\":39,"));
    assert!(lines_of(&rotated(&path, 1)).first().unwrap().starts_with("{\"n\":20,"));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_hard_limit_holds_at_line_boundaries_for_a_whole_batch() {
    let dir = temp_dir("hard");
    let mut sink = FileSink::new(dir.clone()).with_limits(1000, 2000, Duration::from_secs(3600));
    let path = sink.path();
    // First rotation is allowed (none before), then the hour blocks the next
    for n in 0..11 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(rotated(&path, 1).exists());
    // One batch of 30 lines on a file of 100 bytes: 19 fit under 2000
    let batch: Vec<String> = (100..130).map(|n| line(n, 100)).collect();
    let done = sink.append(&batch).unwrap();
    assert_eq!(done.written, 19);
    assert_eq!(fs::metadata(&path).unwrap().len(), 2000, "no batch overshoots the limit");
    let err = sink.append(&[line(200, 100)]).unwrap_err();
    assert!(err.get_ref().map_or(false, |e| e.is::<Full>()), "{}", err);
    assert!(!rotated(&path, 2).exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_failed_rotation_keeps_the_trail_going_and_is_tried_again() {
    let dir = temp_dir("fail-rotate");
    let mut sink = FileSink::new(dir.clone()).with_limits(1000, 3000, Duration::ZERO);
    let path = sink.path();
    for n in 0..10 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    FAIL_ROTATION.with(|f| f.set(true));
    // The rename fails: the lines go on into the same file, within the
    // budget
    for n in 10..15 {
        assert_eq!(sink.append(&[line(n, 100)]).unwrap().written, 1, "line {} lost", n);
    }
    assert_eq!(lines_of(&path).len(), 15);
    assert!(!rotated(&path, 1).exists());
    FAIL_ROTATION.with(|f| f.set(false));
    // Tried again once the retry time has come
    sink.rotate_retry_at = Some(Instant::now());
    sink.append(&[line(15, 100)]).unwrap();
    assert_eq!(lines_of(&rotated(&path, 1)).len(), 15);
    assert_eq!(lines_of(&path).len(), 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_rotation_interval_counts_from_the_last_rotation_not_from_the_old_file() {
    let dir = temp_dir("rotate-age");
    let mut sink = FileSink::new(dir.clone()).with_limits(1000, 100_000, Duration::from_secs(3600));
    let path = sink.path();
    for n in 0..11 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(rotated(&path, 1).exists());
    // `.1` was last written long before; the rotation was just now
    let old = SystemTime::now() - Duration::from_secs(7200);
    fs::File::options()
        .write(true)
        .open(rotated(&path, 1))
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(old))
        .unwrap();
    for n in 11..30 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(!rotated(&path, 2).exists(), "a second rotation within the hour");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn half_a_line_from_a_crash_is_ended_before_the_next_line() {
    let dir = temp_dir("crash");
    let mut sink = FileSink::new(dir.clone());
    let path = sink.path();
    sink.append(&[line(1, 50)]).unwrap();
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"{\"n\":2,\"p\":\"xx").unwrap();
    drop(f);
    let mut sink = FileSink::new(dir.clone());
    sink.append(&[line(3, 50), line(4, 50)]).unwrap();
    let lines = lines_of(&path);
    let parsed: Vec<bool> = lines
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
        .collect();
    assert_eq!(parsed, vec![true, false, true, true]);
    assert_eq!(lines[1], "{\"n\":2,\"p\":\"xx");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn writers_at_once_rotate_once_and_lose_no_line() {
    for trial in 0..20 {
        let dir = temp_dir("writers");
        let mut first = FileSink::new(dir.clone());
        for n in 0..9 {
            first.append(&[line(n, 100)]).unwrap();
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let dir = dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut sink = FileSink::new(dir).with_limits(1000, 100_000, Duration::from_secs(3600));
                    barrier.wait();
                    for n in 0..5 {
                        sink.append(&[line(100 * (w + 1) + n, 100)]).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let path = dir.join(FILE_NAME);
        assert!(!rotated(&path, 2).exists(), "trial {}: rotated twice", trial);
        let mut all = lines_of(&path);
        all.extend(lines_of(&rotated(&path, 1)));
        assert_eq!(all.len(), 9 + 8 * 5, "trial {}", trial);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn a_held_lock_doesnt_stall_the_writer() {
    let dir = temp_dir("lock");
    let mut sink = FileSink::new(dir.clone()).with_lock_wait(Duration::from_millis(300));
    sink.append(&[line(1, 50)]).unwrap();
    let holder = fs::OpenOptions::new().read(true).write(true).open(dir.join(LOCK_NAME)).unwrap();
    holder.lock().unwrap();
    let started = Instant::now();
    let err = sink.append(&[line(2, 50)]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    holder.unlock().unwrap();
    assert_eq!(sink.append(&[line(3, 50)]).unwrap().written, 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
mod unix_tricks {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    /// The entries of `base` whose name starts with `prefix`.
    fn aside(base: &Path, prefix: &str) -> Vec<PathBuf> {
        fs::read_dir(base)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(&format!("{}.untrusted-", prefix)))
            .collect()
    }

    #[test]
    fn folder_is_0750_and_file_0640_of_the_writer_even_under_a_strict_umask() {
        let base = temp_dir("modes");
        fs::create_dir_all(&base).unwrap();
        let dir = base.join("audit");
        let old = unsafe { libc::umask(0o077) };
        let mut sink = FileSink::new(dir.clone());
        let done = sink.append(&[line(1, 50)]);
        unsafe { libc::umask(old) };
        done.unwrap();
        let d = fs::metadata(&dir).unwrap();
        let f = fs::metadata(sink.path()).unwrap();
        assert_eq!(d.mode() & 0o7777, 0o750);
        assert_eq!(f.mode() & 0o7777, 0o640);
        assert_eq!((d.uid(), f.uid()), (me(), me()));
        assert!(aside(&base, "audit").is_empty(), "our own folder was moved aside");
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_folder_found_with_other_modes_is_moved_aside_unopened() {
        let base = temp_dir("planted");
        let dir = base.join("audit");
        fs::create_dir_all(&dir).unwrap();
        // Planted before the feature: another mode bit and a forged line
        fs::write(dir.join(FILE_NAME), b"{\"forged\":true}\n").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        let mut sink = FileSink::new(dir.clone());
        sink.append(&[line(1, 50)]).unwrap();
        let moved = aside(&base, "audit");
        assert_eq!(moved.len(), 1);
        // Moved as it was: not repaired, its file untouched
        assert_eq!(fs::metadata(&moved[0]).unwrap().mode() & 0o7777, 0o770);
        assert_eq!(fs::read(moved[0].join(FILE_NAME)).unwrap(), b"{\"forged\":true}\n");
        // The trail starts clean in a folder we made
        assert_eq!(lines_of(&dir.join(FILE_NAME)), vec![line(1, 50)]);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o750);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_link_or_a_file_in_the_folders_place_is_moved_aside() {
        let base = temp_dir("folder-link");
        fs::create_dir_all(base.join("elsewhere")).unwrap();
        fs::set_permissions(base.join("elsewhere"), fs::Permissions::from_mode(0o750)).unwrap();
        let dir = base.join("audit");
        std::os::unix::fs::symlink(base.join("elsewhere"), &dir).unwrap();
        FileSink::new(dir.clone()).append(&[line(1, 50)]).unwrap();
        assert!(!base.join("elsewhere").join(FILE_NAME).exists(), "written through the link");
        assert!(fs::symlink_metadata(&dir).unwrap().is_dir());
        assert_eq!(aside(&base, "audit").len(), 1);
        let dir2 = base.join("audit2");
        fs::write(&dir2, b"a file").unwrap();
        FileSink::new(dir2.clone()).append(&[line(2, 50)]).unwrap();
        assert!(dir2.is_dir());
        assert_eq!(fs::read(&aside(&base, "audit2")[0]).unwrap(), b"a file");
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_folder_swapped_in_while_held_is_moved_aside() {
        // Someone who may write the parent (a group-writable /var/log)
        // renames our folder away and puts their own in its place
        let base = temp_dir("swap");
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o775)).unwrap();
        let dir = base.join("audit");
        let mut sink = FileSink::new(dir.clone());
        sink.append(&[line(1, 50)]).unwrap();
        fs::rename(&dir, base.join("stolen")).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        fs::write(dir.join(FILE_NAME), b"{\"forged\":true}\n").unwrap();
        sink.append(&[line(2, 50)]).unwrap();
        let moved = aside(&base, "audit");
        assert_eq!(moved.len(), 1, "the impostor is moved aside");
        assert_eq!(fs::read(moved[0].join(FILE_NAME)).unwrap(), b"{\"forged\":true}\n");
        assert_eq!(lines_of(&dir.join(FILE_NAME)), vec![line(2, 50)]);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_hard_link_or_a_symlink_in_the_files_place_is_moved_aside() {
        let base = temp_dir("file-links");
        fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim");
        fs::write(&victim, b"keep\n").unwrap();
        let dir = base.join("audit");
        let mut sink = FileSink::new(dir.clone());
        sink.append(&[line(1, 50)]).unwrap();
        // A second name for the file, made from outside
        fs::hard_link(dir.join(FILE_NAME), base.join("other-name")).unwrap();
        sink.append(&[line(2, 50)]).unwrap();
        assert_eq!(lines_of(&base.join("other-name")), vec![line(1, 50)], "nothing written through a second link");
        assert_eq!(lines_of(&dir.join(FILE_NAME)), vec![line(2, 50)]);
        assert_eq!(aside(&dir, FILE_NAME).len(), 1);
        // A symlink in the file's place
        fs::remove_file(dir.join(FILE_NAME)).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(FILE_NAME)).unwrap();
        sink.append(&[line(3, 50)]).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep\n");
        assert_eq!(lines_of(&dir.join(FILE_NAME)), vec![line(3, 50)]);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_fifo_at_a_state_name_never_blocks_and_state_is_bounded() {
        let dir = temp_dir("fifo");
        let folder = Folder::open_or_create(&dir).unwrap();
        let fifo = std::ffi::CString::new(dir.join("x.state").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o640) }, 0);
        let started = Instant::now();
        assert_eq!(folder.read_state("x.state").unwrap(), None);
        assert!(started.elapsed() < Duration::from_secs(1));
        folder.write_state("y.state", b"hello").unwrap();
        assert_eq!(folder.read_state("y.state").unwrap().unwrap(), b"hello");
        assert_eq!(fs::metadata(dir.join("y.state")).unwrap().mode() & 0o7777, 0o640);
        folder.write_state("z.state", &vec![b'a'; MAX_STATE + 1]).unwrap();
        assert!(folder.read_state("z.state").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_existing_folder_is_only_opened_never_made() {
        let dir = temp_dir("existing");
        assert!(Folder::open_existing(&dir).unwrap().is_none());
        assert!(!dir.exists());
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Folder::open_existing(&dir).unwrap().is_none(), "not ours: not used");
        fs::remove_dir_all(&dir).unwrap();
    }
}
