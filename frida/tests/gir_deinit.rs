/*
 * Copyright © 2026 Kirby Kuehl
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

//! `frida::deinit`, alone in its own test binary: deinitializing frida-core ends it for
//! the rest of the process.

use frida::{Cancellable, DeviceManager, ErrorKind};

#[test]
fn deinit_waits_for_every_handle_and_release_and_then_is_final() {
    let manager = DeviceManager::new().unwrap();
    let device = manager.get_local_device().unwrap();
    let error = frida::deinit().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{error}");

    // Still running: the refusal changed nothing.
    assert!(!device.name().is_empty());
    let cancellable = Cancellable::new().unwrap();

    // A session in this process with a script loaded, as a program has at its end. What
    // dropping their owners queues (an unload, a detach, a close) is asynchronous: each
    // is still under way on frida-core's thread after the last handle here has gone.
    let session = device.attach(0, None, None).unwrap();
    let script = session.create_script("1;", None, None).unwrap();
    script.load(None).unwrap();
    drop((script, session, manager, device));
    let error = frida::deinit().unwrap_err();
    assert_eq!(
        error.kind(),
        ErrorKind::InvalidOperation,
        "the cancellable is alive"
    );
    drop(cancellable);

    // The releases were queued when their owners dropped; `deinit` refuses until the last
    // of them has finished, and not merely started. (`frida_deinit` stops the main loop
    // they run on, and then waits for the connections they have yet to close: called
    // under one, it never returns.)
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match frida::deinit() {
            Ok(()) => break,
            Err(error) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "never released: {error}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
    frida::deinit().expect("deinitializing again does nothing");

    // Where a constructor used to panic, it now says why it cannot.
    let error = DeviceManager::new().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{error}");
    let error = Cancellable::new().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidOperation);
}
