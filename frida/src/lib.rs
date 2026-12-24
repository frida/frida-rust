/*
 * Copyright © 2020-2022 Keegan Saunders
 * Copyright © 2022 Jean Marchand
 * Copyright © 2026 Kirby Kuehl
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

//! Rust bindings for [Frida](https://frida.re)'s core: find devices, spawn and attach to
//! processes, and load JavaScript instrumentation into them.
//!
//! This is the Rust counterpart of frida-python and frida-node. It wraps frida-core, the
//! library behind the `frida` command-line tools, and is generated from the same
//! description of frida-core's API (the `frida-core.gir` file in every frida-core devkit)
//! that those bindings are generated from, so every class, method, property and signal
//! they have is here too, under the same names. (Frida's in-process instrumentation
//! engine, Gum, is the separate `frida-gum` crate.)
//!
//! # Getting started
//!
//! ```toml
//! [dependencies]
//! frida = { version = "0.17", features = ["auto-download"] }
//! ```
//!
//! frida-core is a C library, linked in statically. With the `auto-download` feature, the
//! build script downloads the frida-core devkit of the Frida release this crate is made
//! for, and links it. Without it, put the devkit's `frida-core.h` and `libfrida-core.a`
//! (`frida-core.lib` on Windows) where the linker finds them, such as `/usr/local/lib` and
//! `/usr/local/include`, or in the `frida-sys` directory of a checkout. Use the devkit of
//! the same release: the bindings call functions as that release declares them.
//!
//! # The flow
//!
//! A program goes from a [`DeviceManager`] to a [`Device`], attaches to a process on it
//! to get a [`Session`], creates a [`Script`] in the session, and then talks to the
//! script: messages both ways, and calls to the functions it exports.
//!
//! ```no_run
//! use frida::{DeviceManager, Message};
//! use serde_json::json;
//!
//! fn main() -> Result<(), frida::Error> {
//!     // 1. The device manager finds devices: this machine, USB, remote frida-servers.
//!     let manager = DeviceManager::new()?;
//!     let device = manager.get_local_device()?;
//!
//!     // 2. Attaching to a process opens a session in it.
//!     let process = device.get_process_by_name("Twitter", None, None)?;
//!     let session = device.attach(process.pid(), None, None)?;
//!
//!     // 3. A script is JavaScript run in the process, with Frida's API.
//!     let script = session.create_script(
//!         r#"
//!         send({ modules: Process.enumerateModules().length });
//!         recv('ping', () => send('pong'));
//!         rpc.exports = { add: (a, b) => a + b };
//!         "#,
//!         None,
//!         None,
//!     )?;
//!
//!     // 4. Its messages arrive on frida-core's thread: pass them on with a channel.
//!     let (sender, messages) = std::sync::mpsc::channel();
//!     let _handler = script.on_message(move |message, _data| {
//!         let _ = sender.send(message);
//!     });
//!     script.load(None)?;
//!
//!     // 5. Post to the script, and call its exports.
//!     script.post_json(&json!({ "type": "ping" }), None)?;
//!     println!("2 + 3 = {}", script.call_export("add", &[json!(2), json!(3)], None)?);
//!     for message in messages.iter().take(2) {
//!         if let Message::Send(send) = message {
//!             println!("the script sent {}", send.payload);
//!         }
//!     }
//!
//!     // 6. Dropping `script`, `session` and `manager` unloads, detaches and closes.
//!     Ok(())
//! }
//! ```
//!
//! - **Devices.** [`DeviceManager::get_local_device`] is this machine;
//!   [`DeviceManager::get_device_by_type`] with [`DeviceType::Usb`] waits for a phone;
//!   [`DeviceManager::add_remote_device`] reaches a `frida-server` over the network; and
//!   [`DeviceManager::enumerate_devices`] lists them all. [`DeviceManager::connect_added`]
//!   and [`connect_removed`](DeviceManager::connect_removed) report them coming and going.
//! - **Processes and apps.** [`Device::enumerate_processes`],
//!   [`Device::enumerate_applications`] (with their `_with_scope` forms, for the icons
//!   and metadata a [`Scope`] asks for), [`Device::get_process_by_name`] and
//!   [`Device::get_frontmost_application`].
//! - **Spawning.** [`Device::spawn`] starts a program, or an app by its identifier,
//!   suspended, with [`SpawnOptions`] for its arguments, environment, working directory and
//!   stdio. Attach to it and load scripts while it waits, then [`Device::resume`] it.
//!   [`Device::enable_spawn_gating`] catches processes the system starts, and
//!   [`Session::enable_child_gating`] the children of an attached one. With
//!   [`Stdio::Pipe`], [`Device::connect_output`] receives what the process writes and
//!   [`Device::input`] writes to its stdin.
//! - **Sessions.** [`Device::attach`] takes [`SessionOptions`], such as the
//!   [`Realm`] and a persist timeout for sessions that survive a dropped connection.
//!   [`Session::connect_detached`] says why a session ended, with the [`Crash`] if the
//!   process crashed.
//! - **Scripts.** [`Session::create_script`] takes JavaScript source;
//!   [`Session::compile_script`] and [`Session::create_script_from_bytes`] precompile it;
//!   [`ScriptOptions`] names the script and picks its runtime (QuickJS or V8). A
//!   TypeScript agent is bundled with a [`Compiler`], as `frida-compile` does.
//!
//! # Messages and RPC
//!
//! A script talks to its host with `send(payload, data)`, and logs with `console.log()`;
//! the host talks back with `post`, which the script receives with `recv()`.
//!
//! - [`Script::on_message`] hands each message parsed, as a [`Message`]: a
//!   [`MessageSend`] with the JSON payload, a [`MessageLog`] with its [`LogLevel`], or a
//!   [`MessageError`] for an exception the script did not catch; binary data comes
//!   beside it. [`Script::connect_message`] has the raw JSON text instead.
//! - [`Script::post_json`] posts a [`serde_json::Value`]; [`Script::post`] posts JSON
//!   text.
//! - [`Script::call_export`] calls a function in the script's `rpc.exports` with JSON
//!   arguments, waits for it (and for the promise it returns), and returns its result as
//!   JSON. A throw comes back as an [`Error`] of kind [`ErrorKind::Rpc`], with the
//!   script's [stack](Error::stack). [`Script::list_exports`] lists them, and
//!   [`Script::call_export_with_data`] also returns binary data.
//!
//! # Blocking calls, and async
//!
//! frida-core's API is asynchronous: each operation has an async form, run on
//! frida-core's own thread, and a blocking `_sync` form that runs it there and waits.
//! frida-python exposes the blocking forms; frida-node wraps the async ones in promises.
//!
//! This crate generates the blocking form, under the operation's plain name:
//! [`Device::spawn`] calls `frida_device_spawn_sync`. So every call returns once the
//! operation is done, and the crate has no `async fn`s. Each such call takes an optional
//! [`Cancellable`]: cancel it from another thread to make the call give up with
//! [`ErrorKind::Cancelled`]. Waits that frida-core bounds take a
//! [`Duration`](std::time::Duration), `None` waiting for ever. In async code, make the
//! calls from a blocking-friendly thread, such as tokio's `spawn_blocking`; every handle
//! is `Send` and `Sync`, so it can be moved there. Async forms that return futures are a
//! later step.
//!
//! # Handles, owners and signals
//!
//! - **Handles.** A class such as [`Device`] or [`Session`] is a handle: a reference to a
//!   frida-core object. Cloning one takes another reference; dropping one gives it back
//!   and releases nothing else. A class dereferences to its parent class, and converts to
//!   every ancestor with `AsRef` and `From`; [`Object::downcast`] goes the other way.
//! - **Owners.** What a call acquires comes back as an [`Owned`]: dropping it releases the
//!   resource (detaches the session, unloads the script, closes the device manager)
//!   without blocking, and a method of the same name, such as
//!   [`Owned::<Session>::detach`], does it now and returns the error.
//!   [`Owned::keep`] gives up ownership, for a script that should stay loaded. The
//!   [`owned`] module lists every owner.
//! - **Options are values.** [`SpawnOptions`], [`SessionOptions`], [`ScriptOptions`] and
//!   the other option and configuration types are plain Rust structs, built in one
//!   expression: `SpawnOptions::new().argv(["ls", "-l"]).cwd("/tmp")`. A field left alone
//!   keeps frida-core's default.
//! - **Rust's types at the boundary.** Strings are `&str` in and `String` out; paths on
//!   this machine are `&Path` and `PathBuf`; lists are `Vec`s; an environment is name and
//!   value pairs; a `GVariant` is a [`Variant`]; and a value frida-core may leave out is an
//!   `Option`. Enumerations convert to and from their raw values, display as frida-core's
//!   name for them (`usb`), and parse from it; a raw value with no variant is `Unknown`.
//! - **Signals** are `connect_*` methods taking a closure, such as
//!   [`Session::connect_detached`] and [`Device::connect_spawn_added`]. They return a
//!   [`SignalHandler`], which disconnects the handler when dropped. Handlers run on
//!   frida-core's thread: send what they receive to another thread, with a channel, and
//!   make blocking calls there. The [`signal`] module has the rules.
//! - **Threads.** Every handle is `Send` and `Sync`, and every value is plain data.
//!   frida-core runs its objects on its own thread; a call from another thread goes
//!   through frida-core's own hand-off, or is run on its thread while the caller waits.
//!
//! # Errors
//!
//! Every call that can fail returns [`Error`]. Its [`kind`](Error::kind) is an
//! [`ErrorKind`] to match on: one of frida-core's error codes
//! ([`ProcessNotFound`](ErrorKind::ProcessNotFound),
//! [`PermissionDenied`](ErrorKind::PermissionDenied),
//! [`ServerNotRunning`](ErrorKind::ServerNotRunning) and the rest), or one of the bindings'
//! own: [`Cancelled`](ErrorKind::Cancelled), [`Rpc`](ErrorKind::Rpc) for an export that
//! threw, [`InvalidArgument`](ErrorKind::InvalidArgument) for a value that cannot be
//! passed to C (a string holding a NUL byte), and [`Unexpected`](ErrorKind::Unexpected)
//! for a value frida-core returned that its declaration rules out. Each method's
//! `# Errors` section lists what it can return. Nothing in the crate panics on such
//! input, and a panic in a closure frida-core calls is caught before it reaches C.
//!
//! # More than attaching
//!
//! - [`Injector`] injects a shared library into a process and calls its entry point;
//!   [`Device::inject_library_file`] does the same through a device, and the [`Inject`]
//!   trait covers both.
//! - [`PortalService`] hosts a portal that instrumented processes join
//!   ([`Session::join_portal`]) and controllers reach, configured with
//!   [`EndpointParameters`]; [`ControlService`] serves this machine as `frida-server`
//!   does.
//! - [`Device::bus`] gives a device's [`Bus`], for messages with the server itself;
//!   [`Device::open_channel`] and [`Device::open_service`] reach the device's channels
//!   and services.
//! - [`PackageManager`] searches and installs npm packages for agents.
//!
//! # Platforms
//!
//! The API is the same on every platform Frida supports, except for a few items that
//! frida-core declares only on some (such as [`WaitKind`], which Windows lacks): their
//! docs say where they are available.
//!
//! # The C API underneath
//!
//! Everything is a safe call into frida-core's C API, which the `frida-sys` crate
//! declares. For what the bindings do not cover, add `frida-sys` (the same version) as a
//! dependency: [`ObjectType::as_raw`] gives a handle's C pointer, such as a
//! `*mut FridaDevice`, which stays valid while the handle lives, and
//! [`ObjectType::from_glib_none`] wraps a pointer from C in a handle. Calls made this way
//! must keep to frida-core's threading rules themselves: [`schedule_on_frida_thread`] runs
//! a closure on frida-core's thread.
//!
//! # frida-core's life
//!
//! The first constructor initializes frida-core, once; nothing needs to be set up first.
//! frida-core then runs for the life of the process, as it does under frida-python and
//! frida-node. A program that wants its threads gone before exiting calls [`deinit`] once
//! everything from the crate has been dropped. [`version`] is the version of frida-core
//! linked in.
//!
//! # Where the API comes from
//!
//! Most of the crate, every class, enumeration, constructor, method, property and signal,
//! is generated into `src/gir/generated/` by `frida_rust`, a Python generator in this
//! repository built on `frida-bindgen`, the generator core frida-python, frida-node and
//! frida-swift share. Their method docs come from frida-core's own documentation.
//! `scripts/update-bindings.sh` regenerates it for the Frida release in `FRIDA_VERSION`.
//! A few conveniences are written by hand beside it in `src/gir/`, and each class's docs
//! name the ones it has: [`Script::on_message`], [`Script::post_json`], RPC
//! ([`Script::call_export`], [`Script::list_exports`],
//! [`Script::call_export_with_data`]), [`DeviceManager::get_local_device`],
//! [`Device::enumerate_processes_with_scope`],
//! [`Device::enumerate_applications_with_scope`], [`Message`], [`Error`], [`Owned`],
//! [`SignalHandler`], [`Cancellable`] and [`Inject`].

#![deny(warnings)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod gir;
pub use gir::*;

mod variant;
pub use variant::Variant;

/// The README's examples, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
