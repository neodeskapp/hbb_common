//! The audit file: JSON lines appended to one fixed path, read by the
//! Wazuh agent on the device.
//!
//! - **Whole lines.** A batch of lines is one `write` to a file opened for
//!   append. A write that stops short (a full disk) or a crash in the
//!   middle of one can leave half a line; the next writer sees that the
//!   file doesn't end in a line break and writes one first. The half line
//!   is no JSON, reaches no Wazuh rule, and the lines around it stay
//!   whole. The file never shrinks: Wazuh's logcollector reads a file that
//!   got shorter again from its start.
//! - **Rotation by rename.** At [`MAX_BYTES`] the file is renamed to
//!   `.1`, `.1` to `.2` (three files: the file and two old ones) and a new
//!   file starts. Wazuh 4.14's logcollector reads a renamed file to its
//!   end through the handle it holds, then opens the path again (measured
//!   on the server's own file, see the server's `console/wazuh/encode`).
//!   Two renames within its check interval (64 s) make it skip the middle
//!   file, so a file is never rotated within [`MIN_ROTATE_AGE`] of the
//!   last rotation; meanwhile it may grow to [`HARD_MAX_BYTES`], beyond
//!   which lines are refused and counted as dropped.
//! - **One writer at a time.** Every process that writes takes an
//!   exclusive lock on a lock file next to it for the batch, and opens the
//!   path afresh, so two processes (the service and its server process)
//!   never rotate under each other.
//! - **Owner and modes.** The folder and the file belong to the writing
//!   process's user (root, or LocalSystem on Windows). On Linux and macOS
//!   the folder is 0750 and the file 0640, no link is followed, and a
//!   folder or file of another user is moved aside and made anew. On
//!   Windows the folder belongs to Administrators and only SYSTEM and
//!   Administrators have rights on it and what is in it; a junction in its
//!   place is removed.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The file is rotated at this size.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Beyond this size, while rotation waits, lines are refused.
pub const HARD_MAX_BYTES: u64 = 20 * 1024 * 1024;
/// Old files kept: `.1` and `.2`.
pub const KEEP: usize = 2;
/// The shortest time between two rotations.
pub const MIN_ROTATE_AGE: Duration = Duration::from_secs(5 * 60);

/// The audit file's name in its folder.
pub const FILE_NAME: &str = "device-audit.json";
const LOCK_NAME: &str = "device-audit.lock";

/// The folder of the audit file. The same for NeoDesk Desktop, the
/// Companion and Headless on one device.
pub fn dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
        return Path::new(&base).join("NeoDesk Audit");
    }
    #[cfg(target_os = "macos")]
    {
        return PathBuf::from("/Library/Logs/NeoDesk Audit");
    }
    #[allow(unreachable_code)]
    PathBuf::from("/var/log/neodesk-audit")
}

/// The audit file the Wazuh agent's `localfile` names.
pub fn path() -> PathBuf {
    dir().join(FILE_NAME)
}

/// The file is past [`HARD_MAX_BYTES`] and may not be rotated yet.
#[derive(Debug)]
pub struct Full;

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the audit file is full until it may be rotated")
    }
}

impl std::error::Error for Full {}

/// Appends lines to the audit file in `dir`.
pub struct FileSink {
    dir: PathBuf,
    max_bytes: u64,
    hard_max_bytes: u64,
    min_rotate_age: Duration,
    #[cfg(windows)]
    secured: bool,
}

impl FileSink {
    /// The sink of the audit file in `dir` with the limits above.
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            max_bytes: MAX_BYTES,
            hard_max_bytes: HARD_MAX_BYTES,
            min_rotate_age: MIN_ROTATE_AGE,
            #[cfg(windows)]
            secured: false,
        }
    }

    /// Other limits, for tests.
    pub fn with_limits(mut self, max_bytes: u64, hard_max_bytes: u64, min_rotate_age: Duration) -> Self {
        self.max_bytes = max_bytes;
        self.hard_max_bytes = hard_max_bytes.max(max_bytes);
        self.min_rotate_age = min_rotate_age;
        self
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// Appends `lines` (each without its line break) in one write. Returns
    /// how many were written whole; a short write counts only the lines
    /// that ended before it stopped.
    pub fn append(&mut self, lines: &[String]) -> io::Result<usize> {
        if lines.is_empty() {
            return Ok(0);
        }
        self.prepare_dir()?;
        let lock = open_lock(&self.dir.join(LOCK_NAME))?;
        lock.lock()?;
        let result = self.append_locked(lines);
        let _ = lock.unlock();
        result
    }

    fn append_locked(&mut self, lines: &[String]) -> io::Result<usize> {
        let path = self.path();
        let mut file = open_data(&path)?;
        let mut len = file.metadata()?.len();
        if len >= self.max_bytes {
            if self.may_rotate() {
                drop(file);
                rotate(&path)?;
                file = open_data(&path)?;
                len = 0;
            } else if len >= self.hard_max_bytes {
                return Err(io::Error::new(io::ErrorKind::Other, Full));
            }
        }
        let mut buf = Vec::with_capacity(lines.iter().map(|l| l.len() + 1).sum::<usize>() + 1);
        if len > 0 && last_byte(&file, len)? != Some(b'\n') {
            // Half a line from a write that stopped short or a crash
            buf.push(b'\n');
        }
        let skip = buf.len();
        for line in lines {
            debug_assert!(!line.contains('\n'));
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
        }
        let written = match file.write(&buf) {
            Ok(n) => n,
            Err(err) => return Err(err),
        };
        let whole = buf[..written.max(skip)][skip..]
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        let _ = file.sync_data();
        if written < buf.len() {
            return Ok(whole);
        }
        Ok(lines.len())
    }

    /// Whether the last rotation is at least the minimum age ago, by the
    /// time `.1` was last written; no `.1` is no rotation yet.
    fn may_rotate(&self) -> bool {
        let old = rotated(&self.path(), 1);
        match fs::symlink_metadata(&old).and_then(|m| m.modified()) {
            Ok(t) => SystemTime::now()
                .duration_since(t)
                .map_or(true, |age| age >= self.min_rotate_age),
            Err(_) => true,
        }
    }

    #[cfg(unix)]
    fn prepare_dir(&mut self) -> io::Result<()> {
        unix::prepare_dir(&self.dir)
    }

    #[cfg(windows)]
    fn prepare_dir(&mut self) -> io::Result<()> {
        windows::prepare_dir(&self.dir)?;
        if !self.secured {
            windows::secure_dir(&self.dir)?;
            self.secured = true;
        }
        Ok(())
    }
}

fn rotated(path: &Path, n: usize) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

/// `.1` becomes `.2` (the oldest goes), the file becomes `.1`.
fn rotate(path: &Path) -> io::Result<()> {
    for n in (1..KEEP).rev() {
        let from = rotated(path, n);
        if fs::symlink_metadata(&from).is_ok() {
            fs::rename(&from, rotated(path, n + 1))?;
        }
    }
    fs::rename(path, rotated(path, 1))
}

#[cfg(unix)]
fn last_byte(file: &File, len: u64) -> io::Result<Option<u8>> {
    use std::os::unix::fs::FileExt;
    let mut b = [0u8; 1];
    match file.read_at(&mut b, len - 1)? {
        1 => Ok(Some(b[0])),
        _ => Ok(None),
    }
}

#[cfg(windows)]
fn last_byte(file: &File, len: u64) -> io::Result<Option<u8>> {
    use std::os::windows::fs::FileExt;
    let mut b = [0u8; 1];
    match file.seek_read(&mut b, len - 1)? {
        1 => Ok(Some(b[0])),
        _ => Ok(None),
    }
}

#[cfg(unix)]
fn open_lock(path: &Path) -> io::Result<File> {
    unix::open_owned(path, false)
}

#[cfg(windows)]
fn open_lock(path: &Path) -> io::Result<File> {
    windows::open_plain(path, false)
}

#[cfg(unix)]
fn open_data(path: &Path) -> io::Result<File> {
    unix::open_owned(path, true)
}

#[cfg(windows)]
fn open_data(path: &Path) -> io::Result<File> {
    windows::open_plain(path, true)
}

/// Moves `path` out of the way as `<name>.untrusted-<seconds>`.
fn move_aside(path: &Path) -> io::Result<()> {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".untrusted-{secs}"));
    fs::rename(path, aside)
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    pub const DIR_MODE: u32 = 0o750;
    pub const FILE_MODE: u32 = 0o640;

    fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    /// The folder exists, is a folder (not a link) of this process's user
    /// and has mode 0750. Anything else in its place is moved aside.
    pub fn prepare_dir(dir: &Path) -> io::Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_dir() && m.uid() == euid() => {
                if m.mode() & 0o7777 != DIR_MODE {
                    fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))?;
                }
                return Ok(());
            }
            Ok(_) => {
                log::warn!("device audit: {} is not a folder of this user, moving it aside", dir.display());
                move_aside(dir)?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        fs::DirBuilder::new().recursive(true).mode(DIR_MODE).create(dir)?;
        // The umask may have taken bits away; set exactly
        fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))
    }

    /// Opens `path` without following a link: for appending (`data`) or as
    /// the lock file. A file of another user, or anything but a regular
    /// file, is moved aside and made anew.
    pub fn open_owned(path: &Path, data: bool) -> io::Result<File> {
        for _ in 0..2 {
            let mut o = OpenOptions::new();
            if data {
                // Read too: the last byte says whether a line was left half
                o.read(true).append(true);
            } else {
                o.read(true).write(true);
            }
            let file = o
                .create(true)
                .mode(FILE_MODE)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path);
            let file = match file {
                Ok(f) => f,
                // A link in the file's place (ELOOP), or a folder
                Err(err) if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::EISDIR) => {
                    move_aside(path)?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let m = file.metadata()?;
            if !m.file_type().is_file() || m.uid() != euid() {
                drop(file);
                log::warn!("device audit: {} is not a file of this user, moving it aside", path.display());
                move_aside(path)?;
                continue;
            }
            if m.mode() & 0o7777 != FILE_MODE {
                file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
            }
            return Ok(file);
        }
        Err(io::Error::new(io::ErrorKind::Other, "the audit file keeps being replaced"))
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::process::CommandExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn is_reparse(m: &fs::Metadata) -> bool {
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// The folder exists and is a folder, not a junction or link; one in
    /// its place is removed (the link, never what it points to).
    pub fn prepare_dir(dir: &Path) -> io::Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(m) if m.is_dir() && !is_reparse(&m) => return Ok(()),
            Ok(m) if is_reparse(&m) => {
                log::warn!("device audit: {} is a link, removing it", dir.display());
                if fs::remove_dir(dir).is_err() {
                    fs::remove_file(dir)?;
                }
            }
            Ok(_) => move_aside(dir)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        fs::create_dir_all(dir)
    }

    /// Gives the folder and everything in it to Administrators and leaves
    /// rights only to SYSTEM and Administrators, inherited by what is
    /// created in it. A user who made the folder first loses it here.
    pub fn secure_dir(dir: &Path) -> io::Result<()> {
        let run = |args: &[&str]| -> io::Result<()> {
            let status = std::process::Command::new("icacls")
                .arg(dir)
                .args(args)
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
            if status.success() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("icacls {args:?} failed on the audit folder"),
                ))
            }
        };
        run(&["/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"])?;
        run(&[
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "/T",
            "/C",
            "/Q",
        ])
    }

    /// Opens `path` without following a reparse point: for appending
    /// (`data`) or as the lock file. Anything but a plain file there is
    /// moved aside.
    pub fn open_plain(path: &Path, data: bool) -> io::Result<File> {
        for _ in 0..2 {
            let mut o = OpenOptions::new();
            if data {
                // Read too: the last byte says whether a line was left half
                o.read(true).append(true);
            } else {
                o.read(true).write(true);
            }
            let file = o
                .create(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            let m = file.metadata()?;
            if !m.is_file() || is_reparse(&m) {
                drop(file);
                move_aside(path)?;
                continue;
            }
            return Ok(file);
        }
        Err(io::Error::new(io::ErrorKind::Other, "the audit file keeps being replaced"))
    }
}

/// A fresh folder name under the system's temporary folder, for tests.
#[cfg(test)]
pub(crate) fn tests_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "neodesk-audit-test-{name}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn rotates_at_the_limit_and_keeps_three_files() {
        let dir = temp_dir("rotate");
        let mut sink = FileSink::new(dir.clone()).with_limits(1000, 100_000, Duration::ZERO);
        let path = sink.path();
        // 100-byte lines: the file passes 1000 bytes after ten of them and
        // rotates before the eleventh
        for n in 0..10 {
            assert_eq!(sink.append(&[line(n, 100)]).unwrap(), 1);
        }
        assert_eq!(fs::metadata(&path).unwrap().len(), 1000);
        assert!(!rotated(&path, 1).exists());
        sink.append(&[line(10, 100)]).unwrap();
        assert_eq!(lines_of(&path).len(), 1);
        assert_eq!(lines_of(&rotated(&path, 1)).len(), 10);
        for n in 11..40 {
            sink.append(&[line(n, 100)]).unwrap();
        }
        // The file and two old ones, never a third
        assert!(rotated(&path, 2).exists());
        assert!(!rotated(&path, 3).exists());
        let newest = lines_of(&path);
        assert!(newest.last().unwrap().starts_with("{\"n\":39,"));
        let older = lines_of(&rotated(&path, 1));
        assert!(older.first().unwrap().starts_with("{\"n\":20,"), "{:?}", older);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn does_not_rotate_twice_within_the_minimum_age_and_refuses_past_the_hard_limit() {
        let dir = temp_dir("min-age");
        let mut sink = FileSink::new(dir.clone()).with_limits(1000, 2000, Duration::from_secs(3600));
        let path = sink.path();
        for n in 0..11 {
            sink.append(&[line(n, 100)]).unwrap();
        }
        // First rotation: there was no .1, so it may
        assert!(rotated(&path, 1).exists());
        // The new file grows past 1000 but may not rotate within the hour,
        // up to the hard limit of 2000
        for n in 11..30 {
            sink.append(&[line(n, 100)]).unwrap();
        }
        assert!(!rotated(&path, 2).exists());
        assert_eq!(fs::metadata(&path).unwrap().len(), 2000);
        let err = sink.append(&[line(30, 100)]).unwrap_err();
        assert!(err.get_ref().map_or(false, |e| e.is::<Full>()), "{}", err);
        assert_eq!(fs::metadata(&path).unwrap().len(), 2000, "nothing written past the limit");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn half_a_line_from_a_crash_is_ended_before_the_next_line() {
        let dir = temp_dir("crash");
        let mut sink = FileSink::new(dir.clone());
        let path = sink.path();
        sink.append(&[line(1, 50)]).unwrap();
        // A crash in the middle of a write leaves the start of a line
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"n\":2,\"p\":\"xx").unwrap();
        drop(f);
        // A new writer (the process started again)
        let mut sink = FileSink::new(dir.clone());
        sink.append(&[line(3, 50), line(4, 50)]).unwrap();
        let lines = lines_of(&path);
        assert_eq!(lines.len(), 4);
        let parsed: Vec<bool> = lines
            .iter()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
            .collect();
        // The half line stands alone, every other line is whole JSON
        assert_eq!(parsed, vec![true, false, true, true]);
        assert_eq!(lines[1], "{\"n\":2,\"p\":\"xx");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writers_at_once_rotate_once_and_lose_no_line() {
        // Eight writers in separate sinks (as the service and its server
        // process are) reach the limit at the same moment. Exactly one
        // rotation may happen within the minimum age, every line lands
        // whole, and none is lost to a second rotation.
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
            for l in &all {
                serde_json::from_str::<serde_json::Value>(l).expect("a whole line");
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn folder_is_0750_and_file_0640_of_the_writer() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = temp_dir("modes");
        // A folder made by someone else with open modes is set right
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let mut sink = FileSink::new(dir.clone());
        sink.append(&[line(1, 50)]).unwrap();
        let d = fs::metadata(&dir).unwrap();
        let f = fs::metadata(sink.path()).unwrap();
        assert_eq!(d.mode() & 0o7777, 0o750);
        assert_eq!(f.mode() & 0o7777, 0o640);
        let me = unsafe { libc::geteuid() };
        assert_eq!(d.uid(), me);
        assert_eq!(f.uid(), me);
        // A file someone opened up again is closed again on the next write
        fs::set_permissions(sink.path(), fs::Permissions::from_mode(0o666)).unwrap();
        sink.append(&[line(2, 50)]).unwrap();
        assert_eq!(fs::metadata(sink.path()).unwrap().mode() & 0o7777, 0o640);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_folder_or_the_file_is_never_followed() {
        let base = temp_dir("links");
        fs::create_dir_all(&base).unwrap();
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let victim = elsewhere.join("victim");
        fs::write(&victim, b"keep\n").unwrap();
        // The file's place holds a link to another file
        let dir = base.join("audit");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(FILE_NAME)).unwrap();
        let mut sink = FileSink::new(dir.clone());
        sink.append(&[line(1, 50)]).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep\n", "the link's target is untouched");
        assert!(!fs::symlink_metadata(dir.join(FILE_NAME)).unwrap().file_type().is_symlink());
        assert_eq!(lines_of(&dir.join(FILE_NAME)).len(), 1);
        // The folder's place holds a link to another folder
        let dir2 = base.join("audit2");
        std::os::unix::fs::symlink(&elsewhere, &dir2).unwrap();
        let mut sink = FileSink::new(dir2.clone());
        sink.append(&[line(2, 50)]).unwrap();
        assert!(!elsewhere.join(FILE_NAME).exists(), "nothing written through the link");
        assert!(fs::symlink_metadata(&dir2).unwrap().file_type().is_dir());
        fs::remove_dir_all(&base).unwrap();
    }
}
