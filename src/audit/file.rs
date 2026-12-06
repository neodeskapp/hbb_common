//! The audit file: JSON lines appended to one fixed path, read by the
//! Wazuh agent on the device.
//!
//! # The folder
//!
//! The folder is made by the writing process (root, or LocalSystem on
//! Windows) with its final rights in the call that creates it: on Linux
//! and macOS owner and group of the writer, mode 0750; on Windows owner
//! Administrators and a protected list that grants SYSTEM and
//! Administrators and nobody else. Whatever is found at the path that
//! isn't exactly that (another owner, another mode bit or entry, a link,
//! a junction, a file) is moved aside under a random name without being
//! opened or changed, and a new folder is made. Nothing found there is
//! trusted or repaired.
//!
//! The writer holds the folder open ([`Folder`]) and does every open,
//! create, rename and delete inside it relative to that handle: `openat`
//! and `renameat` on Linux and macOS; on Windows the handle is opened
//! without delete sharing, so nobody can rename or replace the folder
//! while it is held, and names inside it are opened without following a
//! reparse point. Before every batch it checks that the path still names
//! the folder it holds; a folder put in its place is moved aside. Files
//! inside must be regular files of the writer with a single link.
//!
//! # The file
//!
//! - **Whole lines.** A batch is one `write` to the file opened for
//!   append, then synced. A write that stops short is ended with a line
//!   break at once; when that fails too, the next batch starts with one.
//!   A half line is no JSON and reaches no Wazuh rule; no other line is
//!   ever joined to it. The file never shrinks: Wazuh's logcollector reads
//!   a file that got shorter again from its start.
//! - **What "written" means:** the line was written and synced to the
//!   disk. Whether Wazuh read it is not known here.
//! - **Rotation by rename** at [`MAX_BYTES`]: `.1` becomes `.2`, the file
//!   becomes `.1`, a new file starts. Wazuh 4.14's logcollector reads a
//!   renamed file to its end through the handle it holds and then opens
//!   the path again (measured on Linux by the server's encoder); on
//!   Windows it opens files with FILE_SHARE_DELETE, so the rename works,
//!   and notices the new file by its file index (`w_fopen_r` and the
//!   rotation check in Wazuh's source at v4.14.11). Two rotations within
//!   its check interval would skip the middle file, so a rotation waits
//!   [`MIN_ROTATE_AGE`] after the last successful one (kept in the folder
//!   for every writer). A rotation that fails is tried again after
//!   [`ROTATE_RETRY`]; meanwhile, and until a rotation is allowed, the
//!   file grows to [`HARD_MAX_BYTES`] and lines beyond that, counted at
//!   line boundaries, are refused and counted as lost.
//! - **One writer at a time.** A lock file in the folder is held for a
//!   batch; a writer waits at most [`LOCK_WAIT`] for it and then counts
//!   its lines as lost.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// The file is rotated at this size.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Beyond this size, while rotation waits or fails, lines are refused.
pub const HARD_MAX_BYTES: u64 = 20 * 1024 * 1024;
/// Old files kept: `.1` and `.2`.
pub const KEEP: usize = 2;
/// The shortest time between two rotations.
pub const MIN_ROTATE_AGE: Duration = Duration::from_secs(5 * 60);
/// After a rotation failed, the next try.
pub const ROTATE_RETRY: Duration = Duration::from_secs(60);
/// The longest a writer waits for another writer's lock.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);
/// The largest state file read from the folder.
pub const MAX_STATE: usize = 64 * 1024;

/// The audit file's name in its folder.
pub const FILE_NAME: &str = "device-audit.json";
const LOCK_NAME: &str = "device-audit.lock";
/// When the last rotation succeeded, in seconds since 1970.
const ROTATED_NAME: &str = "device-audit.rotated";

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
    // /var/lib, not /var/log: /var/log can be writable for a group
    // (root:syslog 0775 on Ubuntu), /var/lib only for root
    #[allow(unreachable_code)]
    PathBuf::from("/var/lib/neodesk-audit")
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

fn other(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_owned())
}

/// A random name for something moved aside.
fn aside_name(name: &str) -> String {
    format!("{}.untrusted-{}", name, uuid::Uuid::new_v4().simple())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The audit folder, held open. See the module.
pub struct Folder {
    path: PathBuf,
    #[cfg(unix)]
    inner: unix::Pinned,
    #[cfg(windows)]
    inner: windows::Pinned,
}

impl Folder {
    /// Opens the folder at `path`, made by this process with its final
    /// rights, moving anything else found there aside first.
    pub fn open_or_create(path: &Path) -> io::Result<Folder> {
        #[cfg(unix)]
        let inner = unix::Pinned::open_or_create(path)?;
        #[cfg(windows)]
        let inner = windows::Pinned::open_or_create(path)?;
        Ok(Folder {
            path: path.to_owned(),
            inner,
        })
    }

    /// Opens the folder at `path` only when it exists and is ours; never
    /// makes one. None when there is none.
    pub fn open_existing(path: &Path) -> io::Result<Option<Folder>> {
        #[cfg(unix)]
        let inner = unix::Pinned::open_existing(path)?;
        #[cfg(windows)]
        let inner = windows::Pinned::open_existing(path)?;
        Ok(inner.map(|inner| Folder {
            path: path.to_owned(),
            inner,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the path still names this folder.
    pub fn still_ours(&self) -> bool {
        self.inner.still_ours()
    }

    fn open_file(&self, name: &str, append: bool) -> io::Result<File> {
        self.inner.open_file(name, append)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn exists(&self, name: &str) -> bool {
        self.inner.exists(name)
    }

    /// Reads a small state file: None when there is none, or when the
    /// name holds anything but a regular file of this process with one
    /// link (that is moved aside). At most [`MAX_STATE`] bytes; never waits
    /// on a pipe.
    pub fn read_state(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        if !self.exists(name) {
            return Ok(None);
        }
        let f = match self.inner.open_read(name)? {
            Some(f) => f,
            None => return Ok(None),
        };
        let mut buf = Vec::new();
        f.take(MAX_STATE as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() > MAX_STATE {
            return Err(other("a state file over its limit"));
        }
        Ok(Some(buf))
    }

    /// Replaces a small state file: written to a new file made exclusively
    /// under a random name, synced, then renamed over the old one.
    pub fn write_state(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let tmp = format!("{}.tmp-{}", name, uuid::Uuid::new_v4().simple());
        let mut f = self.inner.create_new(&tmp)?;
        let written = f.write_all(bytes).and_then(|_| f.sync_data());
        drop(f);
        if let Err(err) = written {
            let _ = self.inner.remove(&tmp);
            return Err(err);
        }
        self.inner.rename(&tmp, name)?;
        self.inner.sync();
        Ok(())
    }

    /// Removes a state file; nothing when there is none.
    pub fn remove_state(&self, name: &str) -> io::Result<()> {
        if self.exists(name) {
            self.inner.remove(name)?;
        }
        Ok(())
    }
}

/// Appends lines to the audit file in its folder.
pub struct FileSink {
    dir: PathBuf,
    folder: Option<Folder>,
    max_bytes: u64,
    hard_max_bytes: u64,
    min_rotate_age: Duration,
    lock_wait: Duration,
    rotate_retry_at: Option<Instant>,
}

/// What a batch came to: how many of the lines were written whole, in
/// order from the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    pub written: usize,
}

impl FileSink {
    /// The sink of the audit file in `dir` with the limits above.
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            folder: None,
            max_bytes: MAX_BYTES,
            hard_max_bytes: HARD_MAX_BYTES,
            min_rotate_age: MIN_ROTATE_AGE,
            lock_wait: LOCK_WAIT,
            rotate_retry_at: None,
        }
    }

    /// Other limits, for tests.
    pub fn with_limits(mut self, max_bytes: u64, hard_max_bytes: u64, min_rotate_age: Duration) -> Self {
        self.max_bytes = max_bytes;
        self.hard_max_bytes = hard_max_bytes.max(max_bytes);
        self.min_rotate_age = min_rotate_age;
        self
    }

    /// Another bound on the wait for the lock, for tests.
    pub fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// The folder, held and checked: made when `create` and missing.
    pub fn folder(&mut self, create: bool) -> io::Result<Option<&Folder>> {
        if let Some(f) = &self.folder {
            if !f.still_ours() {
                log::warn!("device audit: the folder was replaced; making it anew");
                self.folder = None;
            }
        }
        if self.folder.is_none() {
            self.folder = if create {
                Some(Folder::open_or_create(&self.dir)?)
            } else {
                Folder::open_existing(&self.dir)?
            };
        }
        Ok(self.folder.as_ref())
    }

    /// Runs `f` with the folder's lock held, waiting for it at most the
    /// lock bound. The folder is made when it is missing.
    pub fn locked<R>(&mut self, f: impl FnOnce(&mut Locked<'_>) -> io::Result<R>) -> io::Result<R> {
        let wait = self.lock_wait;
        self.folder(true)?;
        let lock = {
            let folder = self.folder.as_ref().ok_or_else(|| other("no folder"))?;
            folder.open_file(LOCK_NAME, false)?
        };
        let deadline = Instant::now() + wait;
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the audit file's lock is held"))
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(err),
            }
        }
        let mut locked = Locked { sink: self };
        let result = f(&mut locked);
        let _ = lock.unlock();
        result
    }

    /// Appends `lines` (each without its line break) under the lock.
    pub fn append(&mut self, lines: &[String]) -> io::Result<Appended> {
        if lines.is_empty() {
            return Ok(Appended { written: 0 });
        }
        self.locked(|w| w.append(lines))
    }
}

/// The sink with its lock held.
pub struct Locked<'a> {
    sink: &'a mut FileSink,
}

impl Locked<'_> {
    pub fn folder(&self) -> &Folder {
        self.sink.folder.as_ref().expect("held while locked")
    }

    /// Appends `lines` in one write, rotating first when the file is due.
    pub fn append(&mut self, lines: &[String]) -> io::Result<Appended> {
        if lines.is_empty() {
            return Ok(Appended { written: 0 });
        }
        let may_rotate = {
            let folder = self.folder();
            let len = folder.open_file(FILE_NAME, true)?.metadata()?.len();
            len >= self.sink.max_bytes && self.may_rotate(folder)
        };
        if may_rotate {
            match rotate(self.folder()) {
                Ok(()) => {
                    self.sink.rotate_retry_at = None;
                    let _ = self.folder().write_state(ROTATED_NAME, now_secs().to_string().as_bytes());
                }
                Err(err) => {
                    log::warn!("device audit: rotation failed, trying again later: {}", err);
                    self.sink.rotate_retry_at = Some(Instant::now() + ROTATE_RETRY);
                }
            }
        }
        let mut file = self.folder().open_file(FILE_NAME, true)?;
        let len = file.metadata()?.len();
        // The budget holds at line boundaries: a line that doesn't fit
        // whole isn't started
        let mut budget = self.sink.hard_max_bytes.saturating_sub(len);
        let mut buf = Vec::new();
        if len > 0 && last_byte(&file, len)? != Some(b'\n') {
            // Half a line from a write that stopped short or a crash
            buf.push(b'\n');
            budget = budget.saturating_sub(1);
        }
        let skip = buf.len();
        let mut taken = 0;
        for line in lines {
            debug_assert!(!line.contains('\n'));
            let need = line.len() as u64 + 1;
            if need > budget {
                break;
            }
            budget -= need;
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
            taken += 1;
        }
        if taken == 0 {
            if skip > 0 {
                let _ = file.write(&buf[..skip]);
            }
            return Err(io::Error::new(io::ErrorKind::Other, Full));
        }
        let written = file.write(&buf)?;
        if written < buf.len() {
            // End the half line at once, so nothing is joined to it
            let _ = file.write(b"\n");
            let _ = file.sync_data();
            let whole = buf[..written.max(skip)][skip..]
                .iter()
                .filter(|b| **b == b'\n')
                .count();
            return Ok(Appended { written: whole });
        }
        file.sync_data()?;
        Ok(Appended { written: taken })
    }

    /// Whether a rotation is allowed now: not while a failed one waits for
    /// its retry, and not within the minimum age of the last successful
    /// one (kept in the folder, so every writer sees it).
    fn may_rotate(&self, folder: &Folder) -> bool {
        if let Some(at) = self.sink.rotate_retry_at {
            if Instant::now() < at {
                return false;
            }
        }
        let last = folder
            .read_state(ROTATED_NAME)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        match last {
            Some(t) => now_secs().saturating_sub(t) >= self.sink.min_rotate_age.as_secs(),
            None => true,
        }
    }
}

fn rotated_name(n: usize) -> String {
    format!("{}.{}", FILE_NAME, n)
}

/// `.1` becomes `.2` (the oldest goes), the file becomes `.1`.
fn rotate(folder: &Folder) -> io::Result<()> {
    #[cfg(test)]
    if tests::FAIL_ROTATION.with(|f| f.get()) {
        return Err(other("rotation refused for the test"));
    }
    for n in (1..KEEP).rev() {
        let from = rotated_name(n);
        if folder.exists(&from) {
            folder.rename(&from, &rotated_name(n + 1))?;
        }
    }
    folder.rename(FILE_NAME, &rotated_name(1))?;
    folder.inner.sync();
    Ok(())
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
mod unix {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    pub const DIR_MODE: u32 = 0o750;
    pub const FILE_MODE: u32 = 0o640;

    fn cstr(s: &[u8]) -> io::Result<CString> {
        CString::new(s).map_err(|_| other("a name with a NUL"))
    }

    fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn egid() -> u32 {
        unsafe { libc::getegid() }
    }

    fn fstat(fd: RawFd) -> io::Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    /// lstat of a name in a folder, without following a link.
    fn stat_at(dir: RawFd, name: &CString) -> io::Result<Option<libc::stat>> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(st))
    }

    fn is_dir(st: &libc::stat) -> bool {
        st.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFDIR as u32
    }

    fn is_file(st: &libc::stat) -> bool {
        st.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFREG as u32
    }

    /// The folder as we make it: ours, our group, exactly 0750.
    fn folder_ok(st: &libc::stat) -> bool {
        is_dir(st) && st.st_uid == euid() && st.st_gid == egid() && st.st_mode as u32 & 0o7777 == DIR_MODE
    }

    /// A file as we make it: regular, ours, one link, exactly 0640.
    fn file_ok(st: &libc::stat) -> bool {
        is_file(st) && st.st_uid == euid() && st.st_nlink == 1 && st.st_mode as u32 & 0o7777 == FILE_MODE
    }

    fn rename_at(dir: RawFd, from: &CString, to: &CString) -> io::Result<()> {
        if unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_dir_at(dir: RawFd, name: &CString) -> io::Result<OwnedFd> {
        let fd = unsafe {
            libc::openat(
                dir,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub struct Pinned {
        parent: OwnedFd,
        name: CString,
        dir: OwnedFd,
        dev: u64,
        ino: u64,
    }

    fn parent_and_name(path: &Path) -> io::Result<(OwnedFd, CString)> {
        let parent = path.parent().ok_or_else(|| other("no parent folder"))?;
        let name = path.file_name().ok_or_else(|| other("no folder name"))?;
        let p = cstr(parent.as_os_str().as_bytes())?;
        let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((unsafe { OwnedFd::from_raw_fd(fd) }, cstr(name.as_bytes())?))
    }

    impl Pinned {
        pub fn open_or_create(path: &Path) -> io::Result<Pinned> {
            let (parent, name) = parent_and_name(path)?;
            for _ in 0..3 {
                let mut made = false;
                match stat_at(parent.as_raw_fd(), &name)? {
                    Some(st) if folder_ok(&st) => {}
                    Some(_) => {
                        log::warn!("device audit: {} is not a folder we made, moving it aside", path.display());
                        let aside = cstr(aside_name(&name.to_string_lossy()).as_bytes())?;
                        rename_at(parent.as_raw_fd(), &name, &aside)?;
                        continue;
                    }
                    None => {
                        // Made with its mode in the creating call; a umask
                        // that took bits away fails the check below
                        let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), DIR_MODE as libc::mode_t) };
                        if rc != 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() != io::ErrorKind::AlreadyExists {
                                return Err(err);
                            }
                            continue;
                        }
                        unsafe { libc::fsync(parent.as_raw_fd()) };
                        made = true;
                    }
                }
                let dir = match open_dir_at(parent.as_raw_fd(), &name) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                if made {
                    // Ours from the creating call: the umask may have taken
                    // mode bits and macOS gives a new folder the parent's
                    // group, so both are set exactly on the handle we made
                    unsafe {
                        libc::fchown(dir.as_raw_fd(), euid(), egid());
                        libc::fchmod(dir.as_raw_fd(), DIR_MODE as libc::mode_t);
                    }
                }
                let st = fstat(dir.as_raw_fd())?;
                if !folder_ok(&st) {
                    // Swapped between the check and the open
                    continue;
                }
                return Ok(Pinned {
                    parent,
                    name,
                    dir,
                    dev: st.st_dev as u64,
                    ino: st.st_ino as u64,
                });
            }
            Err(other("the audit folder keeps being replaced"))
        }

        pub fn open_existing(path: &Path) -> io::Result<Option<Pinned>> {
            let (parent, name) = parent_and_name(path)?;
            match stat_at(parent.as_raw_fd(), &name)? {
                Some(st) if folder_ok(&st) => {}
                _ => return Ok(None),
            }
            let dir = open_dir_at(parent.as_raw_fd(), &name)?;
            let st = fstat(dir.as_raw_fd())?;
            if !folder_ok(&st) {
                return Ok(None);
            }
            Ok(Some(Pinned {
                parent,
                name,
                dir,
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
            }))
        }

        pub fn still_ours(&self) -> bool {
            matches!(stat_at(self.parent.as_raw_fd(), &self.name),
                Ok(Some(st)) if st.st_dev as u64 == self.dev && st.st_ino as u64 == self.ino && folder_ok(&st))
        }

        pub fn exists(&self, name: &str) -> bool {
            cstr(name.as_bytes()).map_or(false, |n| matches!(stat_at(self.dir.as_raw_fd(), &n), Ok(Some(_))))
        }

        fn open_at(&self, name: &CString, flags: i32) -> io::Result<File> {
            let fd = unsafe {
                libc::openat(
                    self.dir.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    FILE_MODE as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        fn move_aside(&self, name: &CString) -> io::Result<()> {
            log::warn!(
                "device audit: {} in the folder is not a file we made, moving it aside",
                name.to_string_lossy()
            );
            let aside = cstr(aside_name(&name.to_string_lossy()).as_bytes())?;
            rename_at(self.dir.as_raw_fd(), name, &aside)
        }

        /// A file made with mode 0640 in the creating call: the umask can
        /// only take bits away, and a file that lost some is moved aside.
        pub fn open_file(&self, name: &str, append: bool) -> io::Result<File> {
            let n = cstr(name.as_bytes())?;
            for _ in 0..3 {
                if let Some(st) = stat_at(self.dir.as_raw_fd(), &n)? {
                    if !file_ok(&st) {
                        self.move_aside(&n)?;
                        continue;
                    }
                }
                let flags = libc::O_RDWR | libc::O_CREAT | if append { libc::O_APPEND } else { 0 };
                let file = match self.open_at(&n, flags) {
                    Ok(f) => f,
                    Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                        self.move_aside(&n)?;
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                let st = fstat(file.as_raw_fd())?;
                if !file_ok(&st) {
                    // Made by us but the umask took bits: set exactly once
                    if is_file(&st) && st.st_uid == euid() && st.st_nlink == 1 && st.st_mode as u32 & 0o7777 & !FILE_MODE == 0 {
                        if unsafe { libc::fchmod(file.as_raw_fd(), FILE_MODE as libc::mode_t) } == 0 {
                            return Ok(file);
                        }
                    }
                    drop(file);
                    self.move_aside(&n)?;
                    continue;
                }
                return Ok(file);
            }
            Err(other("a file in the audit folder keeps being replaced"))
        }

        pub fn open_read(&self, name: &str) -> io::Result<Option<File>> {
            let n = cstr(name.as_bytes())?;
            match stat_at(self.dir.as_raw_fd(), &n)? {
                None => return Ok(None),
                Some(st) if !file_ok(&st) => {
                    self.move_aside(&n)?;
                    return Ok(None);
                }
                Some(_) => {}
            }
            let file = match self.open_at(&n, libc::O_RDONLY) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            if !file_ok(&fstat(file.as_raw_fd())?) {
                return Ok(None);
            }
            Ok(Some(file))
        }

        pub fn create_new(&self, name: &str) -> io::Result<File> {
            let n = cstr(name.as_bytes())?;
            let f = self.open_at(&n, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
            unsafe { libc::fchmod(f.as_raw_fd(), FILE_MODE as libc::mode_t) };
            Ok(f)
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            rename_at(self.dir.as_raw_fd(), &cstr(from.as_bytes())?, &cstr(to.as_bytes())?)
        }

        pub fn remove(&self, name: &str) -> io::Result<()> {
            let n = cstr(name.as_bytes())?;
            if unsafe { libc::unlinkat(self.dir.as_raw_fd(), n.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn sync(&self) {
            unsafe { libc::fsync(self.dir.as_raw_fd()) };
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use winapi::shared::minwindef::{DWORD, FALSE, LPVOID};
    use winapi::shared::winerror::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use winapi::um::accctrl::SE_FILE_OBJECT;
    use winapi::um::aclapi::GetSecurityInfo;
    use winapi::um::fileapi::{CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, OPEN_EXISTING};
    use winapi::um::handleapi::INVALID_HANDLE_VALUE;
    use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
    use winapi::shared::sddl::{ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1};
    use winapi::um::securitybaseapi::{EqualSid, GetAce, GetSecurityDescriptorControl};
    use winapi::um::winbase::{LocalFree, MoveFileExW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    use winapi::um::winnt::{
        ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_ACE_TYPE, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_LIST_DIRECTORY,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PACL, PSECURITY_DESCRIPTOR, PSID, READ_CONTROL, SE_DACL_PROTECTED,
        SYNCHRONIZE,
    };

    /// Owner Administrators; a protected list: SYSTEM and Administrators,
    /// full control, inherited by everything made inside.
    const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The folder held open without delete sharing: nobody can rename,
    /// delete or replace it while this handle lives.
    pub struct Pinned {
        dir: PathBuf,
        handle: File,
    }

    struct LocalSid(PSID);
    impl Drop for LocalSid {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    struct LocalSd(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSd {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    fn sid(s: &str) -> io::Result<LocalSid> {
        let w = wide(OsStr::new(s));
        let mut p: PSID = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalSid(p))
    }

    fn info(handle: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle.as_raw_handle() as _, &mut i) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(i)
    }

    /// Whether the folder behind `handle` is exactly as we make it: a
    /// folder, no reparse point, owner Administrators (or SYSTEM), a
    /// protected list of two entries for SYSTEM and Administrators with
    /// full control, inherited by files and folders, and nothing else.
    fn folder_ok(handle: &File) -> io::Result<bool> {
        let i = info(handle)?;
        if i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 || i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(false);
        }
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: PACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle() as _,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _sd = LocalSd(sd);
        let system = sid("S-1-5-18")?;
        let admins = sid("S-1-5-32-544")?;
        let owner_ok = unsafe { EqualSid(owner, admins.0) != 0 || EqualSid(owner, system.0) != 0 };
        let mut control = 0u16;
        let mut revision: DWORD = 0;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if !owner_ok || control & SE_DACL_PROTECTED == 0 || dacl.is_null() {
            return Ok(false);
        }
        let count = unsafe { (*(dacl as *const ACL)).AceCount };
        if count != 2 {
            return Ok(false);
        }
        let (mut seen_system, mut seen_admins) = (false, false);
        for n in 0..count as DWORD {
            let mut ace: LPVOID = std::ptr::null_mut();
            if unsafe { GetAce(dacl, n, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let ace = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE
                || ace.Header.AceFlags != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                || ace.Mask != FILE_ALL_ACCESS
            {
                return Ok(false);
            }
            let ace_sid = &ace.SidStart as *const DWORD as PSID;
            if unsafe { EqualSid(ace_sid, system.0) } != 0 {
                seen_system = true;
            } else if unsafe { EqualSid(ace_sid, admins.0) } != 0 {
                seen_admins = true;
            } else {
                return Ok(false);
            }
        }
        Ok(seen_system && seen_admins)
    }

    /// Opens the folder without following a reparse point and without
    /// delete sharing.
    fn pin(dir: &Path) -> io::Result<File> {
        let w = wide(dir.as_os_str());
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(h as _) })
    }

    fn move_aside(path: &Path) -> io::Result<()> {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let to = path.with_file_name(aside_name(&name));
        let (from, to) = (wide(path.as_os_str()), wide(to.as_os_str()));
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Creates the folder with its final security descriptor; false when
    /// something is at the path already.
    fn create(dir: &Path) -> io::Result<bool> {
        let sddl = wide(OsStr::new(SDDL));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1 as DWORD,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _sd = LocalSd(sd);
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lpSecurityDescriptor: sd,
            bInheritHandle: FALSE,
        };
        let w = wide(dir.as_os_str());
        if unsafe { CreateDirectoryW(w.as_ptr(), &mut sa) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(true)
    }

    impl Pinned {
        pub fn open_or_create(dir: &Path) -> io::Result<Pinned> {
            for _ in 0..3 {
                create(dir)?;
                match pin(dir) {
                    Ok(handle) => {
                        if folder_ok(&handle)? {
                            return Ok(Pinned {
                                dir: dir.to_owned(),
                                handle,
                            });
                        }
                        drop(handle);
                        log::warn!("device audit: {} is not a folder we made, moving it aside", dir.display());
                        move_aside(dir)?;
                    }
                    Err(_) => {
                        // A file or a link that doesn't open as a folder
                        move_aside(dir)?;
                    }
                }
            }
            Err(other("the audit folder keeps being replaced"))
        }

        pub fn open_existing(dir: &Path) -> io::Result<Option<Pinned>> {
            match pin(dir) {
                Ok(handle) => {
                    if folder_ok(&handle)? {
                        Ok(Some(Pinned {
                            dir: dir.to_owned(),
                            handle,
                        }))
                    } else {
                        Ok(None)
                    }
                }
                Err(_) => Ok(None),
            }
        }

        /// The folder can't be renamed or replaced while it is held; the
        /// handle is checked again anyway.
        pub fn still_ours(&self) -> bool {
            folder_ok(&self.handle).unwrap_or(false)
        }

        pub fn exists(&self, name: &str) -> bool {
            std::fs::symlink_metadata(self.dir.join(name)).is_ok()
        }

        fn open(&self, name: &str, o: &mut std::fs::OpenOptions) -> io::Result<File> {
            o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(self.dir.join(name))
        }

        /// A plain file with one link and no reparse point.
        fn file_ok(f: &File) -> io::Result<bool> {
            let i = info(f)?;
            Ok(i.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && i.nNumberOfLinks == 1)
        }

        pub fn open_file(&self, name: &str, append: bool) -> io::Result<File> {
            for _ in 0..3 {
                let mut o = std::fs::OpenOptions::new();
                o.read(true).create(true);
                if append {
                    o.append(true);
                } else {
                    o.write(true);
                }
                let f = match self.open(name, &mut o) {
                    Ok(f) => f,
                    Err(_) => {
                        move_aside(&self.dir.join(name))?;
                        continue;
                    }
                };
                if !Self::file_ok(&f)? {
                    drop(f);
                    move_aside(&self.dir.join(name))?;
                    continue;
                }
                return Ok(f);
            }
            Err(other("a file in the audit folder keeps being replaced"))
        }

        pub fn open_read(&self, name: &str) -> io::Result<Option<File>> {
            let f = match self.open(name, std::fs::OpenOptions::new().read(true)) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            if !Self::file_ok(&f)? {
                drop(f);
                move_aside(&self.dir.join(name))?;
                return Ok(None);
            }
            Ok(Some(f))
        }

        pub fn create_new(&self, name: &str) -> io::Result<File> {
            self.open(name, std::fs::OpenOptions::new().write(true).create_new(true))
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            std::fs::rename(self.dir.join(from), self.dir.join(to))
        }

        pub fn remove(&self, name: &str) -> io::Result<()> {
            std::fs::remove_file(self.dir.join(name))
        }

        pub fn sync(&self) {}
    }
}

/// A fresh folder name under the system's temporary folder, for tests.
#[cfg(test)]
pub(crate) fn tests_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "neodesk-audit-test-{}-{}-{}",
        name,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
