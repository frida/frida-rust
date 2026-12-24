use frida::DeviceManager;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = DeviceManager::new()?;
    let device = manager.get_local_device()?;
    let args: Vec<String> = std::env::args().collect();
    let [_, pid] = args.as_slice() else {
        eprintln!("Usage: {} <PID>", args[0]);
        std::process::exit(1);
    };
    let pid = pid.parse::<u32>()?;

    println!("[*] Frida version: {}", frida::version());
    println!("[*] Device name: {}", device.name());

    #[cfg(target_os = "macos")]
    let script_source = include_bytes!("../../../../target/release/libinject_example.dylib");
    #[cfg(windows)]
    let script_source = include_bytes!("../../../../target/release/inject_example.dll");
    #[cfg(not(any(target_os = "macos", windows)))]
    let script_source = include_bytes!("../../../../target/release/libinject_example.so");
    let id = device.inject_library_blob(pid, script_source, "injected_function", "w00t", None)?;

    println!("*** Injected, id={id}");
    Ok(())
}
