/*
 * Copyright © 2026 Kirby Kuehl
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

//! The tests frida-swift (`Tests/FridaTests/FridaTests.swift`) and frida-python
//! (`tests/test_bindgen.py`) run against their own bindings generated from frida-core's
//! GIR, ported. Each test names the one it comes from.
//!
//! As there, most attach to this test's own process (pid 0) on the local device, so no
//! other target is needed.
//!
//! Not ported, because this crate has nothing to run them against:
//!
//! - the tests of an `AuthenticationService` or a `WebRequestHandler` implemented in the
//!   binding's own language: the interfaces cannot be implemented from Rust. The portal
//!   test here authenticates with frida-core's own `StaticAuthenticationService` instead;
//! - the tests of each language's facade: keyword arguments, `repr`, asyncio, Swift's
//!   `Identifiable`, and the generators' own output.

// The helpers of these tests fail the test by panicking, as the tests themselves may
// (clippy.toml allows that in a test, but not in a helper outside one).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use frida::{
    AuthenticationService, BuildOptions, Compiler, Device, DeviceManager, DeviceType,
    EndpointParameters, ErrorKind, FileMonitor, JsCompression, Message, ObjectType, Owned,
    PackageManager, PortalService, Realm, RemoteDeviceOptions, Scope, Script, ScriptOptions,
    Session, SessionDetachReason, SessionOptions, SourceMaps, SpawnOptions,
    StaticAuthenticationService,
};
use serde_json::{Value, json};
use std::sync::mpsc::channel;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

/// Attaching to this process from two tests at once is not something to test by accident.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

const WAIT: Duration = Duration::from_secs(10);

/// One manager for every test that attaches to this process: see `gir_signals.rs`.
static MANAGER: LazyLock<Owned<DeviceManager>> =
    LazyLock::new(|| DeviceManager::new().expect("a device manager"));

fn local_device() -> Device {
    MANAGER.get_local_device().expect("the local device")
}

fn attach() -> Owned<Session> {
    local_device()
        .attach(0, None, None)
        .expect("attach to this process")
}

fn script(session: &Session, source: &str) -> Owned<Script> {
    session
        .create_script(source, None, None)
        .expect("create the script")
}

/// A process the local device lists: this one, but on Android, where frida-core lists
/// processes through a helper inside the calling process, which leaves that process out.
fn known_pid() -> u32 {
    #[cfg(target_os = "android")]
    return std::os::unix::process::parent_id();
    #[cfg(not(target_os = "android"))]
    std::process::id()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .expect("bind a port")
        .local_addr()
        .expect("its address")
        .port()
}

/// The variables a spawned [`lab_rat_reports`] is told what to do with.
const OUTPUT_VARIABLE: &str = "FRIDA_RUST_LAB_RAT_OUTPUT";
const VALUE_VARIABLE: &str = "FRIDA_RUST_LAB_RAT_VALUE";

/// A program the spawn tests run: nothing, for long enough to be attached to. Where
/// frida-swift and frida-python spawn `/bin/sleep` and `/bin/sh`, these spawn this test
/// binary, which is built for the architecture under test: a 32-bit frida-core cannot
/// spawn the 64-bit programs of the machine it is tested on.
#[test]
#[ignore = "a program the spawn tests run"]
fn lab_rat_idles() {
    std::thread::sleep(Duration::from_secs(120));
}

/// A program the spawn tests run: writes the value it was given, and whether it has the
/// environment of the test that spawned it, to the file it was given.
#[test]
#[ignore = "a program the spawn tests run"]
fn lab_rat_reports() {
    let Some(output) = std::env::var_os(OUTPUT_VARIABLE) else {
        return;
    };
    let value = std::env::var(VALUE_VARIABLE).unwrap_or_default();
    let environment = if std::env::var_os("PATH").is_some() {
        "inherited"
    } else {
        "bare"
    };
    std::fs::write(output, format!("{value}|{environment}")).expect("write the report");
}

/// This test binary, and the arguments that make it run only `lab_rat`.
#[cfg(not(target_os = "android"))]
fn lab_rat(lab_rat: &str) -> (String, Vec<String>) {
    let program = std::env::current_exe().expect("this test binary");
    let program = program.to_str().expect("a UTF-8 path").to_string();
    let argv = vec![
        program.clone(),
        "--ignored".to_string(),
        "--exact".to_string(),
        lab_rat.to_string(),
    ];
    (program, argv)
}

/// frida-swift: `testEnumerateDevicesAndProcesses`.
#[test]
fn the_local_device_is_listed_with_its_processes() {
    let devices = MANAGER.enumerate_devices(None).expect("devices");
    let device = devices
        .iter()
        .find(|device| device.device_type() == DeviceType::Local)
        .expect("a local device");
    assert!(!device.id().is_empty());

    let processes = device.enumerate_processes(None, None).expect("processes");
    assert!(!processes.is_empty(), "expected running processes");
    assert!(processes.iter().any(|process| process.pid() == known_pid()));
}

/// frida-python: `test_get_local_device_returns_wrapped_device`, `test_device_type_property`
/// and `test_toplevel_attach_and_query` (its system parameters).
#[test]
fn the_local_device_describes_itself() {
    let device = local_device();
    assert_eq!(device.id(), "local");
    assert_eq!(device.device_type().to_string(), "local");
    let parameters = device
        .query_system_parameters(None)
        .expect("system parameters");
    assert!(parameters.contains_key("arch"), "{parameters:?}");
}

/// frida-swift: `testErrorMapping`.
#[test]
fn a_bad_lookup_is_a_typed_error() {
    let error = local_device()
        .get_process_by_pid(0x7fff_fffe, None, None)
        .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::ProcessNotFound | ErrorKind::InvalidArgument | ErrorKind::PermissionDenied
        ),
        "{error:?}"
    );
}

/// frida-python: `test_device_get_process_by_name`. frida-python looks the name up itself
/// and raises `ProcessNotFoundError`; frida-core's own lookup, which this calls, reports
/// the same thing as an invalid argument.
#[test]
fn a_process_name_nothing_has_is_not_found() {
    let error = local_device()
        .get_process_by_name("frida-nonexistent-process-zzz", None, None)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArgument, "{error}");
    assert_eq!(error.message(), "Process not found");
}

/// frida-swift: `testAttachAndLoadScript`.
#[test]
fn attaching_creates_and_loads_a_script() {
    let _serial = serial();
    let session = attach();
    assert!(!session.is_detached());
    let script = script(&session, "const x = 1 + 1;");
    script.load(None).expect("load");
    assert!(!script.is_destroyed());
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-python: `test_bool_accessors_are_properties`.
#[test]
fn lost_and_detached_are_reported() {
    let _serial = serial();
    assert!(!local_device().is_lost());
    let session = attach();
    assert!(!session.is_detached());
    session.handle().detach(None).expect("detach");
    assert!(session.is_detached());
    drop(session.keep());
}

/// frida-swift: `testScriptMessageSignal`; frida-python: `test_script_message_round_trip`.
#[test]
fn a_sent_message_arrives() {
    let _serial = serial();
    let session = attach();
    let script = script(&session, "send({ hello: 'world' });");
    let (sender, receiver) = channel();
    let _handler = script.on_message(move |message, _| {
        let _ = sender.send(message);
    });
    script.load(None).expect("load");

    match receiver.recv_timeout(WAIT).expect("the message") {
        Message::Send(send) => assert_eq!(send.payload, json!({"hello": "world"})),
        other => panic!("expected a send, got {other:?}"),
    }
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-python: `test_script_log_handler_receives_console_log`.
#[test]
fn console_log_arrives_as_a_log_message() {
    let _serial = serial();
    let session = attach();
    let script = script(&session, "console.log('hello from script');");
    let (sender, receiver) = channel();
    let _handler = script.on_message(move |message, _| {
        let _ = sender.send(message);
    });
    script.load(None).expect("load");

    match receiver.recv_timeout(WAIT).expect("the log message") {
        Message::Log(log) => {
            assert_eq!(log.level, frida::LogLevel::Info);
            assert_eq!(log.payload, "hello from script");
        }
        other => panic!("expected a log, got {other:?}"),
    }
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-swift: `testRpcExports`; frida-python: `test_rpc_round_trip` and
/// `test_script_list_exports`.
#[test]
fn rpc_exports_are_listed_and_called() {
    let _serial = serial();
    let session = attach();
    let script = script(
        &session,
        "rpc.exports = { add: (a, b) => a + b, echo: (x) => x };",
    );
    script.load(None).expect("load");

    let mut exports = script.list_exports(None).expect("list exports");
    exports.sort();
    assert_eq!(exports, ["add", "echo"]);
    assert_eq!(
        script
            .call_export("add", &[json!(3), json!(4)], None)
            .unwrap(),
        json!(7)
    );
    assert_eq!(
        script.call_export("echo", &[json!("hello")], None).unwrap(),
        json!("hello")
    );
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-python: `test_script_rpc_error_propagates` and
/// `test_rpc_exception_str_surfaces_message`.
#[test]
fn an_rpc_export_that_throws_is_an_error_with_its_message() {
    let _serial = serial();
    let session = attach();
    let script = script(
        &session,
        "rpc.exports = { boom: () => { throw new Error('kaboom'); } };",
    );
    script.load(None).expect("load");

    let error = script.call_export("boom", &[], None).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Rpc);
    assert_eq!(error.message(), "kaboom");
    assert!(error.to_string().contains("kaboom"), "{error}");
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-swift: `testRpcOnUnloadedScriptThrows`; frida-python:
/// `test_script_rpc_raises_after_destroy`.
#[test]
fn rpc_on_an_unloaded_script_is_an_error() {
    let _serial = serial();
    let session = attach();
    let script = script(&session, r#"rpc.exports = { ping() { return "pong"; } };"#);
    script.load(None).expect("load");
    assert_eq!(
        script.call_export("ping", &[], None).unwrap(),
        json!("pong")
    );
    script.handle().unload(None).expect("unload");

    let error = script.call_export("ping", &[], None).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{error}");
    assert!(error.message().contains("destroyed"), "{error}");
    session.detach(None).expect("detach");
}

/// frida-swift: `testProcessDetailsDescription`; frida-python: `test_facade_repr`.
#[test]
fn a_process_prints_its_pid_and_name() {
    let processes = local_device()
        .enumerate_processes(None, None)
        .expect("processes");
    let known = processes
        .iter()
        .find(|process| process.pid() == known_pid())
        .expect("a process known to be running");
    let text = format!("{known:?}");
    assert!(text.contains(&known.pid().to_string()), "{text}");
    assert!(text.contains(&known.name()), "{text}");

    let text = format!("{:?}", local_device());
    assert!(text.contains("local"), "{text}");
}

/// frida-swift: `testOpenChannelThrows`.
#[test]
fn opening_a_channel_nothing_listens_on_is_an_error() {
    assert!(
        local_device()
            .open_channel("tcp:127.0.0.1:1", None)
            .is_err()
    );
}

/// frida-swift: `testOpenServiceThrows`.
#[test]
fn opening_a_service_that_is_not_there_is_an_error() {
    assert!(
        local_device()
            .open_service("dbus:example.invalid", None)
            .is_err()
    );
}

/// frida-swift: `testSessionDetachTerminalEvent`.
#[test]
fn detaching_delivers_the_detached_signal() {
    let _serial = serial();
    let session = attach();
    let (sender, receiver) = channel();
    let _handler = session.connect_detached(move |reason, _| {
        let _ = sender.send(reason);
    });
    session.handle().detach(None).expect("detach");
    assert_eq!(
        receiver.recv_timeout(WAIT).expect("the detached signal"),
        SessionDetachReason::ApplicationRequested
    );
    drop(session.keep());
}

/// frida-swift: `testInvalidScriptThrows`.
#[test]
fn a_script_that_is_not_javascript_is_an_error() {
    let _serial = serial();
    let session = attach();
    let result = session
        .create_script("@@@ not valid javascript @@@", None, None)
        .and_then(|script| script.load(None));
    assert!(result.is_err());
    session.detach(None).expect("detach");
}

/// frida-swift: `testEnumerateApplications`.
#[test]
fn applications_are_listed_with_their_identifiers() {
    let applications = local_device()
        .enumerate_applications(None, None)
        .expect("applications");
    for application in applications {
        assert!(!application.identifier().is_empty());
    }
}

/// frida-swift: `testSpawnResumeKill`; frida-python: `test_attach_accepts_pid`.
#[cfg(not(target_os = "android"))]
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn a_program_is_spawned_resumed_attached_to_and_killed() {
    let _serial = serial();
    let device = local_device();
    let (program, argv) = lab_rat("lab_rat_idles");
    let options = SpawnOptions::new().argv(argv).env([("LUMA_TEST", "1")]);
    let pid = device
        .spawn(&program, Some(&options), None)
        .expect("spawn the program");
    assert!(pid > 0);
    device.resume(pid, None).expect("resume");
    // Injectors cannot yet handle a process that has not finished initializing.
    std::thread::sleep(Duration::from_millis(100));
    let attached = device.attach(pid, None, None);
    device.kill(pid, None).expect("kill");
    let session = attached.expect("attach to the spawned program");
    assert_eq!(session.pid(), pid);
    drop(session.keep());
}

/// Spawns [`lab_rat_reports`] with `options`, which name `output`, and returns its report.
#[cfg(not(target_os = "android"))]
fn report_of(options: &SpawnOptions, output: &std::path::Path) -> String {
    let device = local_device();
    let (program, _) = lab_rat("lab_rat_reports");
    let pid = device.spawn(&program, Some(options), None).expect("spawn");
    device.resume(pid, None).expect("resume");

    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let report = std::fs::read_to_string(output).unwrap_or_default();
        if !report.is_empty() || std::time::Instant::now() >= deadline {
            return report;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// frida-python: `test_spawn_accepts_program_as_list` and `test_spawn_accepts_env_as_dict`.
/// The arguments choose what the program runs, and `env` adds to the environment it
/// inherits.
#[cfg(not(target_os = "android"))]
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn spawn_arguments_and_env_reach_the_program() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let output = directory.path().join("report.txt");
    let (_, argv) = lab_rat("lab_rat_reports");
    let options = SpawnOptions::new().argv(argv).env([
        (OUTPUT_VARIABLE, output.to_str().expect("a UTF-8 path")),
        (VALUE_VARIABLE, "envp-as-dict"),
    ]);
    let inherited = if std::env::var_os("PATH").is_some() {
        "inherited"
    } else {
        "bare"
    };
    assert_eq!(
        report_of(&options, &output),
        format!("envp-as-dict|{inherited}")
    );
}

/// frida-python: `test_spawn_accepts_envp_and_bytes_argv`. `envp` is the whole environment.
/// Not on Windows, where a program cannot start without the system's variables.
#[cfg(all(unix, not(target_os = "android")))]
#[cfg_attr(
    target_os = "macos",
    ignore = "frida-core cannot spawn a target on the macOS runner"
)]
#[test]
fn spawn_envp_is_the_whole_environment() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let output = directory.path().join("report.txt");
    let (_, argv) = lab_rat("lab_rat_reports");
    let options = SpawnOptions::new().argv(argv).envp([
        (OUTPUT_VARIABLE, output.to_str().expect("a UTF-8 path")),
        (VALUE_VARIABLE, "envp-full"),
    ]);
    assert_eq!(report_of(&options, &output), "envp-full|bare");
}

/// frida-swift: `testIconAccessors`.
#[test]
fn icons_are_safe_to_read_even_when_absent() {
    let device = local_device();
    let _icon = device.icon();
    let processes = device
        .enumerate_processes_with_scope(Scope::Full, None)
        .expect("processes with parameters");
    let known = processes
        .iter()
        .find(|process| process.pid() == known_pid())
        .expect("a process known to be running");
    let _icons = known.parameters().get("icons");
}

/// frida-swift: `testCreateScriptFromBytes`; frida-python: `test_compile_script_returns_bytes`
/// and `test_create_script_from_bytes_positional_name`.
#[test]
fn a_compiled_script_loads_from_its_bytes() {
    let _serial = serial();
    let session = attach();
    let bytes = session
        .compile_script("rpc.exports = { ping: () => 1 };", None, None)
        .expect("compile");
    assert!(!bytes.is_empty());
    let options = ScriptOptions::new().name("my-script");
    let script = session
        .create_script_from_bytes(&bytes, Some(&options), None)
        .expect("create the script from its bytes");
    script.load(None).expect("load");
    assert!(!script.is_destroyed());
    assert_eq!(script.call_export("ping", &[], None).unwrap(), json!(1));
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-python: `test_create_script_positional_name`.
#[test]
fn a_script_takes_a_name() {
    let _serial = serial();
    let session = attach();
    let options = ScriptOptions::new().name("my-script");
    let script = session
        .create_script("rpc.exports = { ping: () => 1 };", Some(&options), None)
        .expect("create the script");
    script.load(None).expect("load");
    assert_eq!(script.call_export("ping", &[], None).unwrap(), json!(1));
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-python: `test_attach_accepts_options_as_kwargs` and
/// `test_attach_accepts_linker_notifier_offsets`.
#[test]
fn attaching_takes_options() {
    let _serial = serial();
    let device = local_device();
    let options = SessionOptions::new()
        .realm(Realm::Native)
        .persist_timeout(Duration::ZERO);
    device
        .attach(0, Some(&options), None)
        .expect("attach with a realm and a persist timeout")
        .detach(None)
        .expect("detach");
    let options = SessionOptions::new().add_linker_notifier_offset(0x100);
    device
        .attach(0, Some(&options), None)
        .expect("attach with a linker notifier offset")
        .detach(None)
        .expect("detach");
}

/// frida-swift: `testGeneratedServiceClasses`.
#[test]
fn generated_service_classes_keep_what_they_are_given() {
    let manager = PackageManager::new().expect("a package manager");
    manager
        .set_registry("https://registry.example/")
        .expect("set the registry");
    assert_eq!(manager.registry(), "https://registry.example/");

    let directory = std::env::temp_dir();
    let monitor = FileMonitor::new(&directory).expect("a file monitor").keep();
    assert_eq!(monitor.path(), directory);
}

/// frida-python: `test_file_monitor_reports_changes`.
#[test]
fn a_file_monitor_reports_changes() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let target = directory.path().join("watched.txt");
    let monitor = FileMonitor::new(&target).expect("a file monitor");
    let (sender, receiver) = channel();
    let _handler = monitor.connect_change(move |path, _, _| {
        let _ = sender.send(path.to_string());
    });
    monitor.enable(None).expect("enable");
    std::fs::write(&target, "hi").expect("write the watched file");
    let changed = receiver.recv_timeout(WAIT);
    monitor.disable(None).expect("disable");
    assert_eq!(std::path::PathBuf::from(changed.expect("a change")), target);
}

/// frida-swift: `testJSONKeepsNumbersApartFromBooleans`, through a script and back.
#[test]
fn json_keeps_numbers_apart_from_booleans() {
    let _serial = serial();
    let session = attach();
    let script = script(&session, "recv(message => send(message));");
    let (sender, receiver) = channel();
    let _handler = script.on_message(move |message, _| {
        let _ = sender.send(message);
    });
    script.load(None).expect("load");
    script
        .post_json(
            &json!({"zero": 0, "one": 1, "no": false, "yes": true, "whole": 1.5}),
            None,
        )
        .expect("post");

    let Message::Send(send) = receiver.recv_timeout(WAIT).expect("the echo") else {
        panic!("expected a send");
    };
    let echoed = send.payload;
    assert_eq!(echoed["zero"].as_i64(), Some(0));
    assert_eq!(echoed["one"].as_i64(), Some(1));
    assert_eq!(echoed["no"], Value::Bool(false));
    assert_eq!(echoed["yes"], Value::Bool(true));
    assert_eq!(echoed["whole"].as_f64(), Some(1.5));
    assert!(!echoed["zero"].is_boolean());
    assert!(!echoed["no"].is_number());
    script.unload(None).expect("unload");
    session.detach(None).expect("detach");
}

/// frida-swift: `testDeviceBusIsOneObject`; frida-python: `test_device_bus_post_accepts_dict`.
#[test]
fn the_device_bus_is_one_object() {
    let device = local_device();
    let bus = device.bus().expect("the bus");
    let again = device.bus().expect("the bus again");
    assert_eq!(bus.as_object().as_ptr(), again.as_object().as_ptr());
    bus.post(r#"{"type":"ping"}"#, None).expect("post");
}

/// frida-swift: `testCompilerBuildOptionsExpansion`.
#[test]
fn building_an_entrypoint_that_does_not_exist_is_an_error() {
    let compiler = Compiler::new(None).expect("a compiler");
    let options = BuildOptions::new()
        .source_maps(SourceMaps::Included)
        .compression(JsCompression::Terser);
    assert!(
        compiler
            .build("/does/not/exist.ts", Some(&options), None)
            .is_err()
    );
}

/// frida-swift: `testPortalServiceConstruction`; frida-python:
/// `test_object_constructor_parameters`.
#[test]
fn a_portal_service_is_built_from_endpoint_parameters() {
    let cluster = EndpointParameters::new(0).address("127.0.0.1");
    let service = PortalService::new(&cluster, None)
        .expect("a portal service")
        .keep();
    assert!(!format!("{service:?}").is_empty());
    let device = service.device().expect("the portal's device");
    assert!(!device.id().is_empty());
}

/// frida-swift: `testImplementedInterfaceReceivesDispatch`; frida-python:
/// `test_implemented_interface_receives_dispatch` and
/// `test_endpoint_parameters_authentication_schemes`. The service that authenticates is
/// frida-core's own, as the interface cannot be implemented from Rust.
#[test]
fn a_portal_authenticates_the_devices_that_connect() {
    let auth = StaticAuthenticationService::new("secret").expect("an authentication service");
    let auth: &AuthenticationService = auth.as_ref();
    let control_port = free_port();
    let control = EndpointParameters::new(control_port)
        .address("127.0.0.1")
        .auth_service(auth);
    let cluster = EndpointParameters::new(free_port()).address("127.0.0.1");
    let service = PortalService::new(&cluster, Some(&control)).expect("a portal service");
    service.start(None).expect("start the portal");
    let address = format!("127.0.0.1:{control_port}");

    let manager = DeviceManager::new().expect("a device manager");
    let wrong = manager
        .add_remote_device(
            &address,
            Some(&RemoteDeviceOptions::new().token("wrong")),
            None,
        )
        .and_then(|device| device.enumerate_processes(None, None));
    let wrong = wrong.expect_err("the wrong token is refused");
    assert_eq!(wrong.kind(), ErrorKind::InvalidArgument, "{wrong}");
    manager.close(None).expect("close the manager");

    let manager = DeviceManager::new().expect("a device manager");
    manager
        .add_remote_device(
            &address,
            Some(&RemoteDeviceOptions::new().token("secret")),
            None,
        )
        .and_then(|device| device.enumerate_processes(None, None))
        .expect("the right token is accepted");
    manager.close(None).expect("close the manager");

    service.stop(None).expect("stop the portal");
}
