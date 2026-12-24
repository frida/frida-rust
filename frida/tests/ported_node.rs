/*
 * Copyright © 2026 Kirby Kuehl
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

//! frida-node's test suite (`test/device_manager.ts`, `device.ts`, `session.ts` and
//! `script.ts`), ported. Each test names the one it comes from.
//!
//! As there, the session and script tests attach to a target program of their own, spawned
//! through the local device: frida-node's `LabRat`. The target here is this test binary
//! running [`lab_rat_idles`], so it is built for the architecture under test and nothing
//! has to be checked in.
//!
//! Two of frida-node's tests are not ported. "should support returning rpc exports object
//! from async method" is about JavaScript promises. And `processData` in "should support
//! rpc" takes its bytes as a list here, because `call_export` passes JSON only.

// Android's local device spawns apps, not programs.
#![cfg(not(target_os = "android"))]
// The helpers of these tests fail the test by panicking, as the tests themselves may
// (clippy.toml allows that in a test, but not in a helper outside one).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use frida::{
    Cancellable, Device, DeviceManager, DeviceType, ErrorKind, LogLevel, Message, Owned, Script,
    ScriptOptions, ScriptRuntime, Session, SpawnOptions, Stdio,
};
use serde_json::{Value, json};
use std::sync::mpsc::channel;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

/// One target at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

const WAIT: Duration = Duration::from_secs(10);

static MANAGER: LazyLock<Owned<DeviceManager>> =
    LazyLock::new(|| DeviceManager::new().expect("a device manager"));

fn local_device() -> Device {
    MANAGER.get_local_device().expect("the local device")
}

/// What the target program runs: nothing, for long enough to be attached to.
#[test]
#[ignore = "the target program the other tests spawn"]
fn lab_rat_idles() {
    std::thread::sleep(Duration::from_secs(120));
}

/// frida-node's `LabRat`: a spawned target, killed when dropped.
struct LabRat {
    device: Device,
    pid: u32,
}

impl LabRat {
    fn start() -> Self {
        let device = local_device();
        let program = std::env::current_exe().expect("this test binary");
        let program = program.to_str().expect("a UTF-8 path");
        let options = SpawnOptions::new()
            .argv([program, "--ignored", "--exact", "lab_rat_idles"])
            .stdio(Stdio::Pipe);
        let pid = device
            .spawn(program, Some(&options), None)
            .expect("spawn the target");
        device.resume(pid, None).expect("resume the target");
        // As frida-node does: injectors cannot yet handle a process that has not
        // finished initializing.
        std::thread::sleep(Duration::from_millis(100));
        Self { device, pid }
    }

    fn attach(&self) -> Owned<Session> {
        self.device
            .attach(self.pid, None, None)
            .expect("attach to the target")
    }

    fn stop(&self) {
        let _ = self.device.kill(self.pid, None);
    }
}

impl Drop for LabRat {
    fn drop(&mut self) {
        self.stop();
    }
}

fn close(session: Owned<Session>) {
    if session.is_detached() {
        drop(session.keep());
    } else {
        session.detach(None).expect("detach");
    }
}

/// `device_manager.ts`: "should enumerate devices".
#[test]
fn device_manager_enumerates_devices() {
    let devices = MANAGER.enumerate_devices(None).expect("devices");
    assert!(!devices.is_empty());
}

/// `device.ts`: "should have some metadata".
#[test]
fn device_has_some_metadata() {
    let device = local_device();
    assert_eq!(device.name(), "Local System");
    assert_eq!(device.device_type(), DeviceType::Local);
    assert_eq!(device.device_type().to_string(), "local");
}

/// `device.ts`: "should enumerate processes".
#[test]
fn device_enumerates_processes() {
    let processes = local_device()
        .enumerate_processes(None, None)
        .expect("processes");
    assert!(!processes.is_empty());
    assert!(!processes[0].name().is_empty());
}

/// `session.ts`: "should have some metadata".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn session_has_some_metadata() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    assert_eq!(session.pid(), target.pid);
    close(session);
}

/// Loads `send(<expression>)` and returns what it sent.
fn evaluate(
    session: &Session,
    expression: &str,
    options: Option<&ScriptOptions>,
) -> Result<Value, frida::Error> {
    let script = session.create_script(&format!("send({expression});"), options, None)?;
    let (sender, receiver) = channel();
    let _handler = script.on_message(move |message, _| {
        let _ = sender.send(message);
    });
    script.load(None)?;
    let message = receiver.recv_timeout(WAIT).expect("a message");
    script.unload(None)?;
    match message {
        Message::Send(send) => Ok(send.payload),
        other => panic!("unexpected message type: {other:?}"),
    }
}

/// `session.ts`: "should support specifying which script runtime to use".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn session_supports_specifying_which_script_runtime_to_use() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();

    assert_eq!(evaluate(&session, "Script.runtime", None).unwrap(), "QJS");
    let default = ScriptOptions::new().runtime(ScriptRuntime::Default);
    assert_eq!(
        evaluate(&session, "Script.runtime", Some(&default)).unwrap(),
        "QJS"
    );
    let qjs = ScriptOptions::new().runtime(ScriptRuntime::Qjs);
    assert_eq!(
        evaluate(&session, "Script.runtime", Some(&qjs)).unwrap(),
        "QJS"
    );

    let bytes = session
        .compile_script("console.log('Hello World!');", Some(&qjs), None)
        .expect("compile");
    assert!(!bytes.is_empty());

    // V8 is left out of some builds of frida-core.
    let v8 = ScriptOptions::new().runtime(ScriptRuntime::V8);
    match evaluate(&session, "Script.runtime", Some(&v8)) {
        Ok(runtime) => assert_eq!(runtime, "V8"),
        Err(error) => assert!(
            error
                .message()
                .contains("V8 runtime not available due to build configuration"),
            "{error}"
        ),
    }
    close(session);
}

/// `script.ts`: "should support rpc".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn script_supports_rpc() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    let script = session
        .create_script(
            r#"
            rpc.exports = {
              add(a, b) {
                const result = a + b;
                if (result < 0)
                  throw new Error('no');
                return result;
              },
              sub(a, b) {
                return a - b;
              },
              speak() {
                const buf = Memory.allocUtf8String('Yo');
                return buf.readByteArray(2);
              },
              speakWithMetadata() {
                const buf = Memory.allocUtf8String('Yo');
                return ['soft', buf.readByteArray(2)];
              },
              processData(val, data) {
                return { val, dump: hexdump(new Uint8Array(data).buffer, { header: false }) };
              },
            };
            "#,
            None,
            None,
        )
        .expect("create the script");
    script.load(None).expect("load");

    assert_eq!(
        script
            .call_export("add", &[json!(2), json!(3)], None)
            .unwrap(),
        json!(5)
    );
    assert_eq!(
        script
            .call_export("sub", &[json!(5), json!(3)], None)
            .unwrap(),
        json!(2)
    );

    let error = script
        .call_export("add", &[json!(1), json!(-2)], None)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Rpc);
    assert_eq!(error.message(), "no");

    let (_, data) = script.call_export_with_data("speak", &[], None).unwrap();
    assert_eq!(data.as_deref(), Some(&[0x59u8, 0x6f][..]));

    let (meta, data) = script
        .call_export_with_data("speakWithMetadata", &[], None)
        .unwrap();
    assert_eq!(meta, json!("soft"));
    assert_eq!(data.as_deref(), Some(&[0x59u8, 0x6f][..]));

    let result = script
        .call_export("processData", &[json!(1337), json!([0x13, 0x37])], None)
        .unwrap();
    assert_eq!(result["val"], json!(1337));
    assert_eq!(
        result["dump"],
        json!("00000000  13 37                                            .7")
    );

    script.unload(None).expect("unload");
    close(session);
}

const WAIT_FOREVER: &str = r#"
rpc.exports = {
  waitForever() {
    return new Promise(() => {});
  }
};
"#;

/// The script is destroyed: what frida-node reports as "Script is destroyed".
fn assert_destroyed(result: Result<Value, frida::Error>) {
    let error = result.expect_err("the call fails");
    assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{error}");
}

/// Calls `waitForever` on another thread, and checks that it is still waiting.
fn wait_forever(
    script: &Script,
    cancellable: Option<Cancellable>,
) -> std::thread::JoinHandle<Result<Value, frida::Error>> {
    let script = script.clone();
    let waiting =
        std::thread::spawn(move || script.call_export("waitForever", &[], cancellable.as_ref()));
    std::thread::sleep(Duration::from_millis(100));
    assert!(!waiting.is_finished(), "the call waits for a reply");
    waiting
}

/// `script.ts`: "should fail rpc request if post() fails".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn script_fails_rpc_request_if_post_fails() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    let script = session
        .create_script("rpc.exports = { init() {} };", None, None)
        .expect("create the script");
    script.load(None).expect("load");

    session.handle().detach(None).expect("detach");

    assert_destroyed(script.call_export("init", &[], None));
    close(session);
}

/// `script.ts`: "should fail rpc request if script is unloaded mid-request".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn script_fails_rpc_request_if_script_is_unloaded_mid_request() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    let script = session
        .create_script(WAIT_FOREVER, None, None)
        .expect("create the script");
    script.load(None).expect("load");

    let waiting = wait_forever(script.handle(), None);
    script.handle().unload(None).expect("unload");

    assert_destroyed(waiting.join().unwrap());
    close(session);
}

/// `script.ts`: "should fail rpc request if session gets detached mid-request".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn script_fails_rpc_request_if_session_gets_detached_mid_request() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    let script = session
        .create_script(WAIT_FOREVER, None, None)
        .expect("create the script");
    script.load(None).expect("load");

    let waiting = wait_forever(script.handle(), None);
    target.stop();

    assert_destroyed(waiting.join().unwrap());
    close(session);
}

/// `script.ts`: "should fail rpc request if cancelled mid-request".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn script_fails_rpc_request_if_cancelled_mid_request() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    let cancellable = Cancellable::new().unwrap();
    let script = session
        .create_script(WAIT_FOREVER, None, Some(&cancellable))
        .expect("create the script");
    script.load(Some(&cancellable)).expect("load");

    let waiting = wait_forever(script.handle(), Some(cancellable.clone()));
    cancellable.cancel();

    let error = waiting.join().unwrap().unwrap_err();
    assert!(error.is_cancelled(), "{error:?}");
    script.unload(None).expect("unload");
    close(session);
}

/// `script.ts`: "should support custom log handler".
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn script_supports_custom_log_handler() {
    let _serial = serial();
    let target = LabRat::start();
    let session = target.attach();
    let script = session
        .create_script("console.error(new Error('test message'))", None, None)
        .expect("create the script");
    let (sender, receiver) = channel();
    let _handler = script.on_message(move |message, _| {
        let _ = sender.send(message);
    });
    script.load(None).expect("load");

    match receiver.recv_timeout(WAIT).expect("the log message") {
        Message::Log(log) => {
            assert_eq!(log.level, LogLevel::Error);
            assert_eq!(log.payload, "Error: test message");
        }
        other => panic!("expected a log, got {other:?}"),
    }
    script.unload(None).expect("unload");
    close(session);
}
