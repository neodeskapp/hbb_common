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
//!   and the code that writes it, with the count of dropped events.
//! - [`file`]: the file itself, its rotation, owner and modes.
//!
//! The app decides where an event is written: a process with full rights
//! (root, LocalSystem) writes the file through [`FileDeliver`]; one without
//! hands its records to the privileged process over IPC.

pub mod event;
pub mod file;
pub mod pipeline;

pub use event::{
    line, AccessChange, AuditSetting, Context, DeviceEvent, Direction, Elevation, EndReason,
    FileTransfer, LetIn, PasswordChange, Peer, Product, Record, Refusal, Route, SecondFactor,
    ServerSetting, Session, SessionKind, Start, Via,
};
pub use file::{FileSink, Full};
pub use pipeline::{Deliver, Pipeline};

/// The description of every device event: types, fields with their types
/// and a sample line each. The server vendors this file and runs it
/// through its catalogue's check.
pub const DESCRIPTION: &str = include_str!("device-events.json");

/// Writes records to the audit file, each with the envelope `context`
/// gives at the moment it is written.
pub struct FileDeliver<C: Fn() -> Context + Send + 'static> {
    sink: FileSink,
    context: C,
}

impl<C: Fn() -> Context + Send + 'static> FileDeliver<C> {
    pub fn new(sink: FileSink, context: C) -> Self {
        Self { sink, context }
    }
}

impl<C: Fn() -> Context + Send + 'static> Deliver for FileDeliver<C> {
    fn deliver(&mut self, records: &[Record]) -> std::io::Result<usize> {
        let ctx = (self.context)();
        let lines: Vec<String> = records
            .iter()
            .map(|r| line(r, &ctx, &event::new_event_id()))
            .collect();
        self.sink.append(&lines)
    }
}

#[cfg(test)]
mod tests;
