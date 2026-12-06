//! The events of the device audit file and the one JSON line each becomes.
//!
//! Every event is a variant of [`DeviceEvent`] with typed fields: a call
//! site can't add a field, give one another name or another type, and no
//! variant has a place for a secret. [`line`] turns a [`Record`] into the
//! line, with the envelope of the server's event (`integration`,
//! `neodesk.schema`, the event block) and `neodesk.event.origin: device`.
//! `device-events.json` next to this file describes every type with its
//! fields and a sample line; the tests hold the builder to it.

use serde_derive::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Version of the field table the lines follow, the server's schema 1.
pub const SCHEMA: u32 = 1;

/// Longest string value in bytes. About 25 text fields at this length
/// stay under the line limit of [`MAX_LINE`] (the Wazuh agent drops lines
/// over 65279 bytes).
pub const MAX_VALUE: usize = 2048;

/// A line must be shorter than this, as the server's catalogue says.
pub const MAX_LINE: usize = 60000;

/// Which NeoDesk app wrote the line.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Product {
    /// NeoDesk Desktop.
    Desktop,
    /// The Companion installed for an organization (`companion=Y`).
    Companion,
    /// An incoming-only build without `companion=Y` (the generic support
    /// app and the console's embedded builds).
    Support,
    /// NeoDesk Headless.
    Headless,
}

/// How a session reached this device.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Through a relay server.
    Relay,
    /// Peer to peer after the ID server brought the two sides together.
    P2p,
    /// Straight to the device's own port, without any server.
    Direct,
}

/// The kind of a session; one connection is one kind.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Remote,
    File,
    Terminal,
    PortForward,
    Camera,
}

/// How a session was let in.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LetIn {
    /// The device's permanent password.
    PermanentPassword,
    /// The one-time password the app shows.
    OneTimePassword,
    /// A person at the device clicked Accept.
    Click,
    /// Unattended access by the device's rule for a caller the server
    /// vouched for, without a click.
    Unattended,
    /// NeoDesk Headless: the server vouched for the caller's account under
    /// the shell's rules.
    ServerVouched,
    /// The two sides swapped roles in a session this device started.
    SwitchSides,
    Unknown,
}

impl LetIn {
    /// Whether nobody at the device took part: the permanent password and
    /// the rules let a caller in alone; a click or a one-time password
    /// needs a person.
    pub fn unattended(self) -> Option<bool> {
        match self {
            LetIn::PermanentPassword | LetIn::Unattended | LetIn::ServerVouched => Some(true),
            LetIn::OneTimePassword | LetIn::Click | LetIn::SwitchSides => Some(false),
            LetIn::Unknown => None,
        }
    }
}

/// The second factor a session gave.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SecondFactor {
    Totp,
    TrustedDevice,
}

/// Why a login was refused.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    WrongPassword,
    TooManyTries,
    SecondFactorFailed,
    /// The caller's address is not on the device's allow list.
    IpNotAllowed,
    /// The caller's ID is not on the device's allow list.
    IdNotAllowed,
    /// A setting or the organization's policy refuses this login.
    BlockedByPolicy,
    /// The kind of session is switched off on this device.
    FeatureDisabled,
    /// The person at the device said no.
    UserDenied,
    /// Nobody answered in time.
    Timeout,
    /// The caller went away before it was let in.
    PeerLeft,
    /// The login named another device's ID.
    WrongId,
    /// Another session holds privacy mode.
    PrivacyMode,
    /// The device takes sessions only while its window is open.
    WindowNotOpen,
    /// Every session must be recorded and this one can't be.
    RecordingUnavailable,
    Other,
}

/// Why a session ended.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The caller closed it or its connection went away.
    PeerLeft,
    /// The person at the device ended it.
    LocalUser,
    /// The NeoDesk server told the device to end it.
    ServerDisconnect,
    /// The connection stopped answering.
    Timeout,
    /// Nobody worked in it for the set time.
    Idle,
    /// A rule ended it (a recording that broke off, a message outside the
    /// session's scope).
    Policy,
    /// The NeoDesk service was stopped.
    ServiceStopped,
    /// The two sides swapped roles.
    SwitchSides,
    Error,
}

/// Which way files went, seen from this device.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// To this device.
    Upload,
    /// From this device.
    Download,
}

/// What came of a caller's request to run the app with administrator
/// rights.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Elevation {
    Started,
    NotNeeded,
    NoPermission,
    Failed,
}

/// What happened to the permanent password. Never its value.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PasswordChange {
    Set,
    Changed,
    Removed,
}

/// A change to how the device lets callers in.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessChange {
    /// The permanent password, without any value.
    Password(PasswordChange),
    /// Accept by password, by click or both (the app's `approve-mode`).
    ApproveMode { old: String, new: String },
    /// Which passwords work (the app's `verification-method`).
    VerificationMethod { old: String, new: String },
}

/// The server settings the device follows.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerSetting {
    RendezvousServer,
    RelayServer,
    ApiServer,
}

/// The audit switches.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditSetting {
    /// Whether the audit file is written.
    AuditFile,
    /// Whether file transfers carry file names.
    AuditFileNames,
}

/// The caller as the device sees it. The ID and name are what the caller
/// says of itself; the address is the connection's.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub ip: String,
}

/// The servers a session came through.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Via {
    pub route: Route,
    /// The ID server that brought the request; empty for a direct session.
    pub rendezvous: String,
    /// The relay server of a relayed session; empty otherwise.
    pub relay: String,
}

/// One connection to this device.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The device's own id of the connection, unique per connection.
    pub id: String,
    /// The NeoDesk server's reference of the session (`nds:...`), when the
    /// server sent one.
    pub reference: String,
    /// The kind; None before the login said it.
    pub kind: Option<SessionKind>,
    pub peer: Peer,
    pub via: Via,
}

/// What a session's start says beyond the session.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub session: Session,
    /// Whether the caller may use keyboard and mouse; false is view only.
    /// None for kinds without a screen (files, terminal, port forward).
    pub control: Option<bool>,
    pub let_in: LetIn,
    pub second_factor: Option<SecondFactor>,
    /// The NeoDesk account of the caller when the server vouched for it.
    pub operator: String,
}

/// A file transfer of a session: one job, one or many files.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileTransfer {
    pub session: Session,
    pub direction: Direction,
    pub count: u64,
    /// The size of all files together, when every file was listed.
    pub bytes: Option<u64>,
    /// The folder or file of the job. Written only while the file-names
    /// switch is on.
    pub path: String,
    /// The largest file's name. Written only while the file-names switch
    /// is on.
    pub largest: String,
}

/// Everything the device audit file records.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceEvent {
    SessionStarted(Start),
    SessionEnded {
        session: Session,
        duration_s: u64,
        reason: EndReason,
    },
    SessionRefused {
        session: Session,
        reason: Refusal,
    },
    FileTransfer(FileTransfer),
    TerminalOpened {
        session: Session,
        terminal_id: i32,
        ok: bool,
    },
    TerminalClosed {
        session: Session,
        terminal_id: i32,
    },
    Elevation {
        session: Session,
        result: Elevation,
    },
    UnattendedChanged(AccessChange),
    ServerChanged {
        setting: ServerSetting,
        old: String,
        new: String,
    },
    AuditChanged {
        setting: AuditSetting,
        on: bool,
    },
    ServiceStarted,
    ServiceStopped,
    /// Events the device couldn't write since the last line: a full queue,
    /// a full or failing disk.
    Dropped {
        count: u64,
    },
}

impl DeviceEvent {
    /// Whether a process without rights may hand this event to the
    /// privileged writer: what happens in a session. Changes of settings
    /// and the service's own events are written only from the privileged
    /// process's own state.
    pub fn may_be_forwarded(&self) -> bool {
        matches!(
            self,
            DeviceEvent::SessionStarted(_)
                | DeviceEvent::SessionEnded { .. }
                | DeviceEvent::SessionRefused { .. }
                | DeviceEvent::FileTransfer(_)
                | DeviceEvent::TerminalOpened { .. }
                | DeviceEvent::TerminalClosed { .. }
                | DeviceEvent::Elevation { .. }
                | DeviceEvent::Dropped { .. }
        )
    }

    /// The event's type, as `neodesk.event.type` gives it.
    pub fn type_name(&self) -> &'static str {
        self.meta().0
    }

    /// Type, category, severity, outcome and subject.
    fn meta(&self) -> (&'static str, &'static str, &'static str, &'static str, &'static str) {
        use DeviceEvent::*;
        match self {
            SessionStarted(_) => ("client.session.started", "session", "info", "success", "Incoming session started"),
            SessionEnded { .. } => ("client.session.ended", "session", "info", "success", "Incoming session ended"),
            SessionRefused { .. } => ("client.session.refused", "session", "warning", "failure", "Incoming session refused"),
            FileTransfer(_) => ("client.file_transfer", "session", "info", "success", "Files transferred in a session"),
            TerminalOpened { ok, .. } => (
                "client.terminal.opened",
                "session",
                "info",
                if *ok { "success" } else { "failure" },
                "Terminal opened in a session",
            ),
            TerminalClosed { .. } => ("client.terminal.closed", "session", "info", "success", "Terminal closed in a session"),
            Elevation { result, .. } => (
                "client.elevation",
                "session",
                "warning",
                match result {
                    self::Elevation::Started | self::Elevation::NotNeeded => "success",
                    self::Elevation::NoPermission | self::Elevation::Failed => "failure",
                },
                "Caller asked for administrator rights",
            ),
            UnattendedChanged(_) => ("client.unattended_changed", "device", "warning", "success", "Unattended access changed on the device"),
            ServerChanged { .. } => ("client.server_changed", "device", "warning", "success", "Server setting changed on the device"),
            AuditChanged { .. } => ("client.audit_changed", "device", "warning", "success", "Device audit switch changed"),
            ServiceStarted => ("client.service.started", "device", "info", "success", "NeoDesk service started"),
            ServiceStopped => ("client.service.stopped", "device", "info", "success", "NeoDesk service stopped"),
            Dropped { .. } => ("client.audit.dropped", "device", "warning", "failure", "Device audit events were lost"),
        }
    }
}

/// An event and when it happened, in milliseconds since 1970. This is what
/// travels from the process that saw the event to the one that writes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub time_ms: i64,
    pub event: DeviceEvent,
}

impl Record {
    /// The event, happening now.
    pub fn now(event: DeviceEvent) -> Self {
        Self {
            time_ms: crate::get_time(),
            event,
        }
    }
}

/// What the writing process knows of the device: the envelope of every
/// line, read when the line is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub device_id: String,
    pub host_name: String,
    /// windows, macos or linux.
    pub os: String,
    pub product: Product,
    pub version: String,
    /// The ID server the device is set to.
    pub rendezvous: String,
    /// The relay server the device is set to.
    pub relay: String,
    /// The address of the NeoDesk console (API server) the device is set
    /// to.
    pub api: String,
    /// The file-names switch: file transfers carry the path and the
    /// largest file's name only while it is on.
    pub file_names: bool,
}

/// A new event id: unique per line.
pub fn new_event_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The time form of every line: RFC 3339 in UTC with milliseconds.
pub fn format_time(time_ms: i64) -> String {
    use chrono::TimeZone;
    match chrono::Utc.timestamp_millis_opt(time_ms).single() {
        Some(t) => t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => "1970-01-01T00:00:00.000Z".to_owned(),
    }
}

/// The value of a JSON object being built: keys stay in the order they
/// were added, so the same event always gives the same bytes.
enum Value {
    Text(String),
    Number(u64),
    Block(Block),
}

#[derive(Default)]
struct Block(Vec<(&'static str, Value)>);

impl Block {
    fn block(&mut self, key: &'static str) -> &mut Block {
        let at = match self.0.iter().position(|(k, _)| *k == key) {
            Some(at) => at,
            None => {
                self.0.push((key, Value::Block(Block::default())));
                self.0.len() - 1
            }
        };
        match &mut self.0[at].1 {
            Value::Block(b) => b,
            _ => unreachable!("{} is a value, not a block", key),
        }
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(|(_, v)| match v {
            Value::Block(b) => b.is_empty(),
            _ => false,
        })
    }

    fn write(&self, out: &mut String) {
        out.push('{');
        let mut first = true;
        for (k, v) in &self.0 {
            if let Value::Block(b) = v {
                if b.is_empty() {
                    continue;
                }
            }
            if !first {
                out.push(',');
            }
            first = false;
            let _ = write!(out, "\"{k}\":");
            match v {
                Value::Text(s) => out.push_str(&serde_json::to_string(s).unwrap_or_default()),
                Value::Number(n) => {
                    let _ = write!(out, "{n}");
                }
                Value::Block(b) => b.write(out),
            }
        }
        out.push('}');
    }
}

/// Builds the blocks of one line and remembers whether a text was cut.
struct Builder {
    root: Block,
    truncated: bool,
}

impl Builder {
    fn new() -> Self {
        Self {
            root: Block::default(),
            truncated: false,
        }
    }

    fn at(&mut self, path: &[&'static str]) -> &mut Block {
        let mut b = &mut self.root;
        for key in path {
            b = b.block(key);
        }
        b
    }

    /// A text field; left out when empty after cleaning.
    fn text(&mut self, path: &[&'static str], key: &'static str, value: &str) {
        let (clean, cut) = clean(value);
        self.truncated |= cut;
        if !clean.is_empty() {
            self.at(path).0.push((key, Value::Text(clean)));
        }
    }

    fn number(&mut self, path: &[&'static str], key: &'static str, value: u64) {
        self.at(path).0.push((key, Value::Number(value.min(MAX_NUMBER))));
    }

    fn yes_no(&mut self, path: &[&'static str], key: &'static str, value: bool) {
        self.text(path, key, if value { "yes" } else { "no" });
    }
}

/// The largest number a line carries: Wazuh and the server read numbers as
/// doubles, exact up to 2^53.
const MAX_NUMBER: u64 = 1 << 53;

/// A value as a line carries it: trimmed, control characters as spaces
/// (Wazuh drops a line with a raw NUL and cuts a value at an escaped one),
/// at most [`MAX_VALUE`] bytes, cut on a character boundary with an
/// ellipsis. The flag says whether it was cut.
fn clean(value: &str) -> (String, bool) {
    let replaced: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = replaced.trim();
    if trimmed.len() <= MAX_VALUE {
        return (trimmed.to_owned(), false);
    }
    let ellipsis = "…";
    let mut end = MAX_VALUE - ellipsis.len();
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}{ellipsis}", &trimmed[..end]), true)
}

fn snake<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

const EVENT: &[&str] = &["neodesk", "event"];
const SERVER: &[&str] = &["neodesk", "server"];
const DEVICE: &[&str] = &["neodesk", "device"];
const ACTOR: &[&str] = &["neodesk", "actor"];
const SESSION: &[&str] = &["neodesk", "session"];
const FILE: &[&str] = &["neodesk", "file"];
const CHANGE: &[&str] = &["neodesk", "change"];

/// The one JSON line of `record`, without the line break, with `event_id`
/// as its id and the envelope from `ctx`.
pub fn line(record: &Record, ctx: &Context, event_id: &str) -> String {
    let (kind, category, severity, outcome, subject) = record.event.meta();
    let mut b = Builder::new();
    b.root.0.push(("integration", Value::Text("neodesk".to_owned())));
    b.at(&["neodesk"]).0.push(("schema", Value::Number(SCHEMA as u64)));
    b.text(EVENT, "id", event_id);
    b.text(EVENT, "type", kind);
    b.text(EVENT, "category", category);
    b.text(EVENT, "action", &kind.replace('.', "_"));
    b.text(EVENT, "outcome", outcome);
    b.text(EVENT, "severity", severity);
    b.text(EVENT, "time", &format_time(record.time_ms));
    b.text(EVENT, "origin", "device");
    b.text(EVENT, "source", "neodesk");
    b.text(EVENT, "subject", subject);
    // The event's own fields come first in the builder's order of blocks
    // below, after the server and device blocks of the envelope.
    b.text(SERVER, "url", &ctx.api);
    b.text(DEVICE, "id", &ctx.device_id);
    b.text(DEVICE, "name", &ctx.host_name);
    b.text(DEVICE, "os", &ctx.os);
    b.text(DEVICE, "version", &ctx.version);
    b.text(DEVICE, "product", &snake(&ctx.product));
    b.text(SERVER, "rendezvous", &ctx.rendezvous);
    b.text(SERVER, "relay", &ctx.relay);

    use DeviceEvent::*;
    match &record.event {
        SessionStarted(start) => {
            session(&mut b, &start.session);
            if let Some(control) = start.control {
                b.yes_no(SESSION, "control", control);
            }
            b.text(SESSION, "auth", &snake(&start.let_in));
            if let Some(unattended) = start.let_in.unattended() {
                b.yes_no(SESSION, "unattended", unattended);
            }
            if let Some(f) = start.second_factor {
                b.text(SESSION, "second_factor", &snake(&f));
            }
            if !start.operator.trim().is_empty() {
                b.text(ACTOR, "kind", "operator");
                b.text(ACTOR, "name", &start.operator);
            }
        }
        SessionEnded {
            session: s,
            duration_s,
            reason,
        } => {
            session(&mut b, s);
            b.number(SESSION, "duration_s", *duration_s);
            b.text(EVENT, "reason", &snake(reason));
        }
        SessionRefused { session: s, reason } => {
            session(&mut b, s);
            b.text(EVENT, "reason", &snake(reason));
        }
        FileTransfer(t) => {
            session(&mut b, &t.session);
            b.text(FILE, "direction", &snake(&t.direction));
            b.number(FILE, "count", t.count);
            if let Some(bytes) = t.bytes {
                b.number(FILE, "size", bytes);
            }
            if ctx.file_names {
                b.text(FILE, "path", &t.path);
                b.text(FILE, "name", &t.largest);
            }
        }
        TerminalOpened {
            session: s,
            terminal_id,
            ..
        }
        | TerminalClosed {
            session: s,
            terminal_id,
        } => {
            session(&mut b, s);
            b.text(SESSION, "terminal_id", &terminal_id.to_string());
        }
        Elevation { session: s, result } => {
            session(&mut b, s);
            b.text(EVENT, "reason", &snake(result));
        }
        UnattendedChanged(change) => match change {
            AccessChange::Password(what) => {
                b.text(CHANGE, "setting", "permanent_password");
                b.text(CHANGE, "action", &snake(what));
            }
            AccessChange::ApproveMode { old, new } => {
                b.text(CHANGE, "setting", "approve_mode");
                b.text(CHANGE, "action", "changed");
                b.text(CHANGE, "old", old);
                b.text(CHANGE, "new", new);
            }
            AccessChange::VerificationMethod { old, new } => {
                b.text(CHANGE, "setting", "verification_method");
                b.text(CHANGE, "action", "changed");
                b.text(CHANGE, "old", old);
                b.text(CHANGE, "new", new);
            }
        },
        ServerChanged { setting, old, new } => {
            b.text(CHANGE, "setting", &snake(setting));
            b.text(
                CHANGE,
                "action",
                match (old.trim().is_empty(), new.trim().is_empty()) {
                    (true, false) => "set",
                    (false, true) => "removed",
                    _ => "changed",
                },
            );
            b.text(CHANGE, "old", old);
            b.text(CHANGE, "new", new);
        }
        AuditChanged { setting, on } => {
            b.text(CHANGE, "setting", &snake(setting));
            b.text(CHANGE, "action", "changed");
            b.text(CHANGE, "old", if *on { "off" } else { "on" });
            b.text(CHANGE, "new", if *on { "on" } else { "off" });
        }
        ServiceStarted | ServiceStopped => {}
        Dropped { count } => {
            b.number(EVENT, "suppressed", *count);
        }
    }
    if b.truncated {
        b.text(EVENT, "truncated", "yes");
    }
    let mut out = String::with_capacity(1024);
    b.root.write(&mut out);
    out
}

fn session(b: &mut Builder, s: &Session) {
    b.text(SESSION, "id", &s.id);
    b.text(SESSION, "ref", &s.reference);
    if let Some(kind) = s.kind {
        b.text(SESSION, "kind", &snake(&kind));
    }
    b.text(SESSION, "from_id", &s.peer.id);
    b.text(SESSION, "from_name", &s.peer.name);
    b.text(SESSION, "from_ip", &s.peer.ip);
    b.text(SESSION, "route", &snake(&s.via.route));
    b.text(SESSION, "rendezvous_server", &s.via.rendezvous);
    b.text(SESSION, "relay_server", &s.via.relay);
}
