/*
 * Copyright © 2026 Kirby Kuehl
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

//! frida-core's API, generated from the `frida-core.gir` that ships in its devkit, and
//! re-exported at the crate root, whose docs are the guide to it.
//!
//! Every class, enumeration, constructor, method, property and signal frida-core
//! describes is generated into `src/gir/generated/` by `frida_rust` in this repository;
//! the other files here are what is written by hand: the runtime the generated code
//! calls, the error and message types, owners and signals, and the conveniences each
//! class's docs name. `scripts/update-bindings.sh` regenerates it for the release in
//! `FRIDA_VERSION`.

mod barebone_ext;
mod device_ext;
mod device_manager_ext;
mod error;
mod generated;
mod gio;
mod inject;
mod kernel_ext;
pub(crate) mod marshal;
mod message;
pub mod owned;
mod pattern_ext;
mod rpc;
pub(crate) mod runtime;
mod script_ext;
pub mod signal;
#[cfg(test)]
mod tests;

pub use error::{Error, ErrorKind};
pub use generated::*;
pub use gio::{Cancellable, File, FileMonitorEvent, IoStream, SocketAddress, TlsCertificate};
pub use inject::Inject;
pub use message::{LogLevel, Message, MessageError, MessageLog, MessageSend};
pub use owned::{Owned, Release};
pub use runtime::{Object, ObjectType, deinit, schedule_on_frida_thread, version};
pub use signal::SignalHandler;
