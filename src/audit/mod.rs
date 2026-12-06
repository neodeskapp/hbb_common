//! The device audit file: NeoDesk Desktop, the Companion and Headless
//! write what happens on the device (incoming sessions, refusals, file
//! transfers, terminals, changes to unattended access and to the server,
//! the service's start and stop) as JSON lines to a fixed path, where the
//! Wazuh agent on the same device reads them.
//!
//! - [`event`]: the typed events and the line each becomes, in the event
//!   format of the NeoDesk server's Wazuh events with
//!   `neodesk.event.origin: device`. `device-events.json` describes every
//!   type, its fields and a sample line for both sides to test against.
//! - [`pipeline`]: the bounded queue between the code that sees an event
//!   and the code that writes it, with the count of lost events.
//! - [`file`]: the folder and the file, their rights, rotation and lock.
//!
//! # One authority
//!
//! The privileged writer ([`FileDeliver`]) decides whether a line is
//! written. Under the folder's lock it compares the switch as its process
//! reads it now with the switch the file last recorded (a marker in the
//! folder, shared by every writing process): switching on writes the "on"
//! line first, switching off writes the "off" line last, and while the
//! file is off nothing is written, also no late event from another
//! process and no count of lost events. A process without rights only
//! forwards what it observed.

pub mod event;
pub mod file;
pub mod pipeline;

pub use event::{
    clip, endpoint, line, redact, AccessChange, ApproveMode, AuditSetting, Context, DeviceEvent,
    Direction, Elevation, EndReason, FileTransfer, LetIn, LineError, PasswordChange, Peer, Product,
    Record, Refusal, Route, SecondFactor, ServerSetting, Session, SessionKind, Start,
    TransferResult, VerificationMethod, Via, MAX_VALUE,
};
pub use file::{FileSink, Folder, Full};
pub use pipeline::{Deliver, Delivered, Pipeline};

/// The description of every device event: types, fields with their types
/// and a sample line each. The server vendors this file and runs it
/// through its catalogue's check.
pub const DESCRIPTION: &str = include_str!("device-events.json");

/// The marker of the switch as the file last recorded it: "on" or "off".
const SWITCH_NAME: &str = "device-audit.switch";
/// Lost records not yet reported, kept for the next process.
const LOST_NAME: &str = "device-audit.lost";

/// Writes records to the audit file, each with the envelope `context`
/// gives at the moment it is written, gated by `switch`: whether the
/// audit file is on as this process reads the setting now.
pub struct FileDeliver<C, S>
where
    C: Fn() -> Context + Send + 'static,
    S: Fn() -> bool + Send + 'static,
{
    sink: FileSink,
    context: C,
    switch: S,
}

impl<C, S> FileDeliver<C, S>
where
    C: Fn() -> Context + Send + 'static,
    S: Fn() -> bool + Send + 'static,
{
    pub fn new(sink: FileSink, context: C, switch: S) -> Self {
        Self { sink, context, switch }
    }
}

fn audit_switch(on: bool) -> Record {
    Record::now(DeviceEvent::AuditChanged {
        setting: AuditSetting::AuditFile,
        on,
    })
}

impl<C, S> Deliver for FileDeliver<C, S>
where
    C: Fn() -> Context + Send + 'static,
    S: Fn() -> bool + Send + 'static,
{
    fn deliver(&mut self, records: &[Record]) -> std::io::Result<Delivered> {
        let wanted = (self.switch)();
        // Off with no folder: nothing to do, and no folder is made
        if !wanted && self.sink.folder(false)?.is_none() {
            return Ok(Delivered::all(records.len()));
        }
        let ctx = (self.context)();
        self.sink.locked(|w| {
            let recorded = w
                .folder()
                .read_state(SWITCH_NAME)?
                .map_or(false, |b| b.as_slice() == b"on");
            if !wanted && !recorded {
                return Ok(Delivered::all(records.len()));
            }
            let mut lines = Vec::with_capacity(records.len() + 2);
            // Which record each line is, to count what got written
            let mut from: Vec<Option<usize>> = Vec::with_capacity(records.len() + 2);
            let mut lost = 0u64;
            if wanted && !recorded {
                if let Ok(l) = line(&audit_switch(true), &ctx, &event::new_event_id()) {
                    lines.push(l);
                    from.push(None);
                }
            }
            for (n, r) in records.iter().enumerate() {
                // The switch's own records only nudge the writer: the
                // transition lines are its own
                if let DeviceEvent::AuditChanged {
                    setting: AuditSetting::AuditFile,
                    ..
                } = r.event
                {
                    continue;
                }
                match line(r, &ctx, &event::new_event_id()) {
                    Ok(l) => {
                        lines.push(l);
                        from.push(Some(n));
                    }
                    Err(err) => {
                        log::warn!("device audit: an event has no line: {}", err);
                        lost += 1;
                    }
                }
            }
            if !wanted && recorded {
                if let Ok(l) = line(&audit_switch(false), &ctx, &event::new_event_id()) {
                    lines.push(l);
                    from.push(None);
                }
            }
            let done = w.append(&lines)?;
            // The marker follows what was written
            if wanted != recorded && done.written == lines.len() {
                w.folder().write_state(SWITCH_NAME, if wanted { b"on" } else { b"off" })?;
            }
            // Records up to the last whole line are handled
            let handled = if done.written == lines.len() {
                records.len()
            } else {
                from[..done.written].iter().rev().find_map(|n| *n).map_or(0, |n| n + 1)
            };
            Ok(Delivered { handled, lost })
        })
    }

    fn save_lost(&mut self, pending: u64) {
        let Ok(Some(folder)) = self.sink.folder(false) else {
            return;
        };
        let _ = if pending == 0 {
            folder.remove_state(LOST_NAME)
        } else {
            folder.write_state(LOST_NAME, pending.to_string().as_bytes())
        };
    }

    fn load_lost(&mut self) -> u64 {
        let Ok(Some(folder)) = self.sink.folder(false) else {
            return 0;
        };
        folder
            .read_state(LOST_NAME)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests;
