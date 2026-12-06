use super::event::*;
use super::*;
use serde_json::Value as J;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn ctx(file_names: bool) -> Context {
    Context {
        device_id: "123456789".to_owned(),
        host_name: "pc-01".to_owned(),
        os: "windows".to_owned(),
        product: Product::Companion,
        version: "1.6.0".to_owned(),
        rendezvous: "desk.example.com".to_owned(),
        relay: "desk.example.com:21117".to_owned(),
        api: "https://desk.example.com".to_owned(),
        file_names,
    }
}

fn via() -> Via {
    Via {
        route: Route::Relay,
        rendezvous: "desk.example.com".to_owned(),
        relay: "desk.example.com:21117".to_owned(),
    }
}

fn session(kind: Option<SessionKind>) -> Session {
    Session {
        id: "5f0c6a1e2b7d4c3a9e8f7a6b5c4d3e2f".to_owned(),
        reference: "nds:0123456789abcdef0123456789abcdef".to_owned(),
        kind,
        peer: Peer {
            id: "987654321".to_owned(),
            name: "Ana's laptop".to_owned(),
            ip: "198.51.100.7".to_owned(),
        },
        via: via(),
    }
}

/// One event of every variant with every field the variant has, and the
/// variants' other shapes (no kind yet, no size, the other enum values
/// that change which fields are written).
pub(crate) fn samples() -> Vec<DeviceEvent> {
    use DeviceEvent::*;
    let s = || session(Some(SessionKind::Remote));
    let mut out = vec![
        SessionStarted(Start {
            session: s(),
            control: Some(true),
            let_in: LetIn::Unattended,
            second_factor: Some(SecondFactor::Totp),
            operator: "ana".to_owned(),
        }),
        SessionEnded {
            session: s(),
            duration_s: 754,
            reason: EndReason::PeerLeft,
        },
        SessionRefused {
            session: session(Some(SessionKind::File)),
            reason: Refusal::WrongPassword,
        },
        FileTransfer(event::FileTransfer {
            session: session(Some(SessionKind::File)),
            direction: Direction::Upload,
            count: 3,
            bytes: Some(1_048_576),
            path: "C:\\Users\\ana\\Documents".to_owned(),
            largest: "report.pdf".to_owned(),
        }),
        TerminalOpened {
            session: session(Some(SessionKind::Terminal)),
            terminal_id: 0,
            ok: true,
        },
        TerminalClosed {
            session: session(Some(SessionKind::Terminal)),
            terminal_id: 0,
        },
        Elevation {
            session: s(),
            result: event::Elevation::Started,
        },
        UnattendedChanged(AccessChange::Password(PasswordChange::Set)),
        ServerChanged {
            setting: ServerSetting::RendezvousServer,
            old: "desk.example.com".to_owned(),
            new: "other.example.net".to_owned(),
        },
        AuditChanged {
            setting: AuditSetting::AuditFile,
            on: false,
        },
        ServiceStarted,
        ServiceStopped,
        Dropped { count: 12 },
    ];
    // The other shapes
    out.extend([
        SessionStarted(Start {
            session: Session {
                via: Via {
                    route: Route::Direct,
                    rendezvous: String::new(),
                    relay: String::new(),
                },
                reference: String::new(),
                ..s()
            },
            control: None,
            let_in: LetIn::Unknown,
            second_factor: None,
            operator: String::new(),
        }),
        SessionRefused {
            session: session(None),
            reason: Refusal::IpNotAllowed,
        },
        FileTransfer(event::FileTransfer {
            session: session(Some(SessionKind::Remote)),
            direction: Direction::Download,
            count: 1,
            bytes: None,
            path: String::new(),
            largest: String::new(),
        }),
        TerminalOpened {
            session: session(Some(SessionKind::Terminal)),
            terminal_id: 2,
            ok: false,
        },
        Elevation {
            session: s(),
            result: event::Elevation::Failed,
        },
        UnattendedChanged(AccessChange::Password(PasswordChange::Removed)),
        UnattendedChanged(AccessChange::ApproveMode {
            old: "password".to_owned(),
            new: "both".to_owned(),
        }),
        UnattendedChanged(AccessChange::VerificationMethod {
            old: "use-temporary-password".to_owned(),
            new: "use-both-passwords".to_owned(),
        }),
        ServerChanged {
            setting: ServerSetting::ApiServer,
            old: String::new(),
            new: "https://desk.example.com".to_owned(),
        },
        AuditChanged {
            setting: AuditSetting::AuditFileNames,
            on: true,
        },
    ]);
    out
}

const TIME: i64 = 1_796_465_700_123; // 2026-12-05T10:15:00.123Z
const ID: &str = "0b9f3c1e-6d2a-4f7b-9c8e-1a2b3c4d5e6f";

fn canonical(event: &DeviceEvent, names: bool) -> String {
    line(
        &Record {
            time_ms: TIME,
            event: event.clone(),
        },
        &ctx(names),
        ID,
    )
}

/// Every leaf of a line as (dotted path, value).
fn leaves(line: &str) -> BTreeMap<String, J> {
    fn walk(prefix: &str, v: &J, out: &mut BTreeMap<String, J>) {
        match v {
            J::Object(m) => {
                assert!(!m.is_empty(), "{}: an empty block", prefix);
                for (k, v) in m {
                    let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                    walk(&p, v, out);
                }
            }
            other => {
                assert!(out.insert(prefix.to_owned(), other.clone()).is_none());
            }
        }
    }
    let v: J = serde_json::from_str(line).expect("one JSON object");
    let mut out = BTreeMap::new();
    walk("", &v, &mut out);
    out
}

struct FieldDesc {
    kind: String,
    values: Vec<String>,
    time: bool,
    ids: bool,
}

struct Description {
    fields: BTreeMap<String, FieldDesc>,
    events: BTreeMap<String, (BTreeSet<String>, String, J)>,
}

fn description() -> Description {
    let d: J = serde_json::from_str(DESCRIPTION).expect("device-events.json is JSON");
    assert_eq!(d["schema"], 1);
    let mut fields = BTreeMap::new();
    for f in d["fields"].as_array().unwrap() {
        let path = f["path"].as_str().unwrap().to_owned();
        let kind = f["type"].as_str().unwrap().to_owned();
        assert!(kind == "string" || kind == "number", "{}: type {}", path, kind);
        let values = f["values"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        let time = f["time"].as_bool().unwrap_or(false);
        let ids = f["id"].as_bool().unwrap_or(false);
        assert!(
            fields
                .insert(path.clone(), FieldDesc { kind, values, time, ids })
                .is_none(),
            "{} twice",
            path
        );
    }
    let mut events = BTreeMap::new();
    for e in d["events"].as_array().unwrap() {
        let t = e["type"].as_str().unwrap().to_owned();
        let f: BTreeSet<String> = e["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        for p in &f {
            assert!(fields.contains_key(p), "{} lists {}, which the field table lacks", t, p);
        }
        let sample = e["sample"].as_str().unwrap().to_owned();
        assert!(events.insert(t.clone(), (f, sample, e.clone())).is_none(), "{} twice", t);
    }
    Description { fields, events }
}

/// The time form the server writes and its catalogue checks.
fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 24
        && s.ends_with('Z')
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.'
        && b.iter()
            .enumerate()
            .all(|(i, c)| [4, 7, 10, 13, 16, 19, 23].contains(&i) || c.is_ascii_digit())
}

/// Checks one line against the description: every field it writes is in
/// the field table with that type and an allowed value, is listed for its
/// event type, and the required envelope is there.
fn check_line(d: &Description, line: &str) -> Result<(), String> {
    if line.len() >= MAX_LINE || line.contains('\n') {
        return Err(format!("line of {} bytes or with a line break", line.len()));
    }
    let l = leaves(line);
    let t = l
        .get("neodesk.event.type")
        .and_then(J::as_str)
        .ok_or("no event type")?
        .to_owned();
    let (listed, _, entry) = d.events.get(&t).ok_or_else(|| format!("{t}: not described"))?;
    for (k, want) in [("category", "category"), ("severity", "severity")] {
        if l.get(&format!("neodesk.event.{k}")) != Some(&entry[want]) {
            return Err(format!("{t}: {k} is not the described one"));
        }
    }
    for required in [
        "integration",
        "neodesk.schema",
        "neodesk.event.id",
        "neodesk.event.type",
        "neodesk.event.category",
        "neodesk.event.action",
        "neodesk.event.outcome",
        "neodesk.event.severity",
        "neodesk.event.time",
        "neodesk.event.origin",
        "neodesk.event.source",
    ] {
        if !l.contains_key(required) {
            return Err(format!("{t}: {required} missing"));
        }
    }
    for (path, value) in &l {
        let f = d
            .fields
            .get(path)
            .ok_or_else(|| format!("{t}: {path} is not in the field table"))?;
        if !listed.contains(path) {
            return Err(format!("{t}: writes {path}, which its description doesn't list"));
        }
        match (f.kind.as_str(), value) {
            ("string", J::String(s)) => {
                if s.is_empty() {
                    return Err(format!("{path}: an empty string"));
                }
                if !f.values.is_empty() && !f.values.contains(s) {
                    return Err(format!("{path}: {s:?} is not one of {:?}", f.values));
                }
                if f.time && !is_time(s) {
                    return Err(format!("{path}: {s:?} is not a time like 2026-12-05T10:15:00.123Z"));
                }
            }
            ("number", J::Number(n)) => {
                if !n.is_u64() {
                    return Err(format!("{path}: {n} is not a whole number"));
                }
                if !f.values.is_empty() && !f.values.contains(&n.to_string()) {
                    return Err(format!("{path}: {n} is not one of {:?}", f.values));
                }
            }
            (kind, other) => return Err(format!("{path}: {other} where a {kind} belongs")),
        }
    }
    Ok(())
}

#[test]
fn every_line_follows_the_description() {
    let d = description();
    for e in samples() {
        for names in [false, true] {
            let l = canonical(&e, names);
            check_line(&d, &l).unwrap_or_else(|err| panic!("{}\n{}", err, l));
        }
    }
}

#[test]
fn the_description_has_every_type_and_a_current_sample_of_each() {
    let d = description();
    let mut seen = BTreeSet::new();
    for e in samples() {
        let t = e.type_name();
        if !seen.insert(t) {
            continue;
        }
        // The first sample of a type is the one in the file, built with
        // file names on so it shows every field
        let (_, sample, _) = d.events.get(t).unwrap_or_else(|| panic!("{} is not described", t));
        assert_eq!(sample, &canonical(&e, true), "the sample of {t} is out of date");
    }
    let described: BTreeSet<&str> = d.events.keys().map(String::as_str).collect();
    assert_eq!(described, seen, "a type is described that no event has");
}

#[test]
fn the_check_fails_on_a_field_of_another_type_or_not_described() {
    // The check above is only worth something if it fails: a field the
    // table lacks, a number written as text, a value outside its list
    let d = description();
    let good = canonical(&samples()[1], true);
    assert!(check_line(&d, &good).is_ok());
    let bad = [
        good.replace("\"duration_s\":754", "\"duration_s\":\"754\""),
        good.replace("\"route\":\"relay\"", "\"route\":\"tunnel\""),
        good.replace("\"from_ip\":", "\"from_address\":"),
        good.replace("\"origin\":\"device\"", "\"origin\":\"devices\""),
        good.replace(".123Z", "Z"),
    ];
    for b in bad {
        assert_ne!(b, good);
        assert!(check_line(&d, &b).is_err(), "should fail: {}", b);
    }
    // A field described for another type only
    let t = canonical(&DeviceEvent::ServiceStarted, true);
    let with_session = t.replacen("\"device\":{", "\"session\":{\"id\":\"x\"},\"device\":{", 1);
    assert!(check_line(&d, &with_session).is_err());
}

#[test]
fn the_envelope_says_where_the_line_comes_from() {
    let l = leaves(&canonical(&DeviceEvent::ServiceStarted, false));
    let s = |p: &str| l[p].as_str().unwrap().to_owned();
    assert_eq!(s("integration"), "neodesk");
    assert_eq!(l["neodesk.schema"], 1);
    assert_eq!(s("neodesk.event.origin"), "device");
    assert_eq!(s("neodesk.event.source"), "neodesk");
    assert_eq!(s("neodesk.event.id"), ID);
    assert_eq!(s("neodesk.event.time"), "2026-12-05T10:15:00.123Z");
    assert_eq!(s("neodesk.event.action"), "client_service_started");
    assert_eq!(s("neodesk.device.id"), "123456789");
    assert_eq!(s("neodesk.device.name"), "pc-01");
    assert_eq!(s("neodesk.device.product"), "companion");
    assert_eq!(s("neodesk.device.version"), "1.6.0");
    assert_eq!(s("neodesk.server.rendezvous"), "desk.example.com");
    assert_eq!(s("neodesk.server.relay"), "desk.example.com:21117");
    assert_eq!(s("neodesk.server.url"), "https://desk.example.com");
}

#[test]
fn every_line_has_its_own_id() {
    let ids: BTreeSet<String> = (0..1000).map(|_| new_event_id()).collect();
    assert_eq!(ids.len(), 1000);
    let sink_dir = file::tests_dir("ids");
    let mut d = FileDeliver::new(FileSink::new(sink_dir.clone()), || ctx(false));
    let recs: Vec<Record> = (0..50).map(|_| Record::now(DeviceEvent::ServiceStarted)).collect();
    assert_eq!(d.deliver(&recs).unwrap(), 50);
    let text = std::fs::read_to_string(sink_dir.join(file::FILE_NAME)).unwrap();
    let ids: BTreeSet<String> = text
        .lines()
        .map(|l| leaves(l)["neodesk.event.id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids.len(), 50);
    std::fs::remove_dir_all(&sink_dir).unwrap();
}

#[test]
fn file_names_only_with_the_switch() {
    let transfer = &samples()[3];
    let off = leaves(&canonical(transfer, false));
    assert!(!off.contains_key("neodesk.file.name"));
    assert!(!off.contains_key("neodesk.file.path"));
    assert_eq!(off["neodesk.file.count"], 3);
    assert_eq!(off["neodesk.file.size"], 1_048_576);
    assert_eq!(off["neodesk.file.direction"], "upload");
    let on = leaves(&canonical(transfer, true));
    assert_eq!(on["neodesk.file.name"], "report.pdf");
    assert_eq!(on["neodesk.file.path"], "C:\\Users\\ana\\Documents");
}

#[test]
fn the_password_change_never_carries_a_value() {
    let l = leaves(&canonical(
        &DeviceEvent::UnattendedChanged(AccessChange::Password(PasswordChange::Changed)),
        true,
    ));
    assert_eq!(l["neodesk.change.setting"], "permanent_password");
    assert_eq!(l["neodesk.change.action"], "changed");
    assert!(!l.contains_key("neodesk.change.old"));
    assert!(!l.contains_key("neodesk.change.new"));
}

/// Names of fields that could carry a secret: keys, passwords, tokens,
/// one-time codes, hashes, clipboard, terminal or file content.
fn secret_name(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "password", "passwd", "secret", "token", "key", "otp", "code", "hash", "salt", "pin",
        "clipboard", "content", "input", "output", "data", "cookie", "credential", "private",
    ]
    .iter()
    .any(|w| p.split(|c| c == '.' || c == '_').any(|part| part == *w))
}

/// Free text that looks like a secret: a long run of hex or base64.
fn secret_value(s: &str) -> bool {
    let mut run = 0;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            run += 1;
            if run >= 40 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[test]
fn no_line_carries_a_secret() {
    let d = description();
    for e in samples() {
        for names in [false, true] {
            let l = canonical(&e, names);
            for (path, value) in leaves(&l) {
                assert!(!secret_name(&path), "{} could carry a secret: {}", path, l);
                let f = &d.fields[&path];
                if let Some(s) = value.as_str() {
                    // Values from a fixed list are ours; ids are random by
                    // design; every other text must not look like a key
                    if f.values.is_empty() && !f.ids {
                        assert!(!secret_value(s), "{} = {:?} looks like a secret", path, s);
                    }
                }
            }
        }
    }
    // The description itself names no such field, so a new one can't be
    // added there either
    for path in d.fields.keys() {
        assert!(!secret_name(path), "{} in device-events.json", path);
    }
}

#[test]
fn the_secret_sweep_fails_on_a_field_that_could_carry_one() {
    for path in [
        "neodesk.session.password",
        "neodesk.session.otp",
        "neodesk.device.key",
        "neodesk.file.content",
        "neodesk.session.terminal_output",
        "neodesk.session.clipboard",
        "neodesk.change.password_hash",
    ] {
        assert!(secret_name(path), "{}", path);
    }
    assert!(!secret_name("neodesk.session.auth"));
    assert!(!secret_name("neodesk.session.from_name"));
    assert!(secret_value("c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA=="));
    assert!(!secret_value("Ana's laptop"));
}

#[test]
fn long_and_hostile_texts_are_cleaned_and_lines_stay_under_the_limit() {
    let long = "\u{0}a\nb\r\u{1b}[31m\t".to_owned() + &"é".repeat(5000);
    let worst = DeviceEvent::FileTransfer(event::FileTransfer {
        session: Session {
            id: long.clone(),
            reference: long.clone(),
            kind: Some(SessionKind::File),
            peer: Peer {
                id: long.clone(),
                name: long.clone(),
                ip: long.clone(),
            },
            via: Via {
                route: Route::Relay,
                rendezvous: long.clone(),
                relay: long.clone(),
            },
        },
        direction: Direction::Download,
        count: u64::MAX,
        bytes: Some(u64::MAX),
        path: long.clone(),
        largest: long.clone(),
    });
    let mut c = ctx(true);
    c.device_id = long.clone();
    c.host_name = long.clone();
    c.version = long.clone();
    c.rendezvous = long.clone();
    c.relay = long.clone();
    c.api = long.clone();
    let l = line(&Record { time_ms: TIME, event: worst }, &c, ID);
    assert!(l.len() < MAX_LINE, "{} bytes", l.len());
    assert!(!l.contains('\n'));
    let got = leaves(&l);
    assert_eq!(got["neodesk.event.truncated"], "yes");
    for (path, v) in &got {
        if let Some(s) = v.as_str() {
            assert!(s.len() <= MAX_VALUE, "{}", path);
            assert!(!s.chars().any(char::is_control), "{}", path);
        }
    }
    // Numbers stay exact for readers that use doubles
    assert_eq!(got["neodesk.file.count"], 1u64 << 53);
    let short = leaves(&canonical(&samples()[0], true));
    assert!(!short.contains_key("neodesk.event.truncated"));
}

#[test]
fn only_session_events_may_come_from_a_process_without_rights() {
    for e in samples() {
        let forwarded = e.may_be_forwarded();
        let session = matches!(
            e.type_name(),
            "client.session.started"
                | "client.session.ended"
                | "client.session.refused"
                | "client.file_transfer"
                | "client.terminal.opened"
                | "client.terminal.closed"
                | "client.elevation"
                | "client.audit.dropped"
        );
        assert_eq!(forwarded, session, "{}", e.type_name());
    }
}

#[test]
fn a_record_survives_the_trip_over_ipc() {
    for e in samples() {
        let r = Record { time_ms: TIME, event: e };
        let wire = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&wire).unwrap(), r);
    }
}

#[test]
fn the_pipeline_writes_to_the_file() {
    let dir = file::tests_dir("pipeline");
    let p = Pipeline::start(FileDeliver::new(FileSink::new(dir.clone()), || ctx(false)), 100);
    for e in samples() {
        assert!(p.submit(Record::now(e)));
    }
    assert!(p.flush(std::time::Duration::from_secs(5)));
    let text = std::fs::read_to_string(dir.join(file::FILE_NAME)).unwrap();
    let d = description();
    assert_eq!(text.lines().count(), samples().len());
    for l in text.lines() {
        check_line(&d, l).unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Writes the samples of device-events.json: run with
/// `ND_WRITE_DEVICE_EVENTS=<path> cargo test print_samples -- --ignored`
/// after a change to the builder, and check the diff by hand. The field
/// table and the field lists are written by hand.
#[test]
#[ignore]
fn print_samples() {
    let mut seen = BTreeSet::new();
    let mut out = BTreeMap::new();
    for e in samples() {
        if seen.insert(e.type_name()) {
            out.insert(e.type_name(), canonical(&e, true));
        }
    }
    let mut fields: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for e in samples() {
        for names in [false, true] {
            fields
                .entry(e.type_name())
                .or_default()
                .extend(leaves(&canonical(&e, names)).into_keys());
        }
    }
    let path = std::env::var("ND_WRITE_DEVICE_EVENTS").expect("ND_WRITE_DEVICE_EVENTS");
    let j = serde_json::json!({ "samples": out, "fields": fields });
    std::fs::write(path, serde_json::to_string_pretty(&j).unwrap()).unwrap();
}
