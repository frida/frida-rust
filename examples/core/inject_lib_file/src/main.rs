use frida::DeviceManager;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = DeviceManager::new()?;
    let device = manager.get_local_device()?;
    let args: Vec<String> = std::env::args().collect();
    let [_, pid, path] = args.as_slice() else {
        eprintln!("Usage: {} <PID> <LIB_FILE_PATH>", args[0]);
        std::process::exit(1);
    };
    let pid = pid.parse::<u32>()?;

    println!("[*] Frida version: {}", frida::version());
    println!("[*] Device name: {}", device.name());

    let id = device.inject_library_file(pid, path, "injected_function", "w00t", None)?;
    println!("*** Injected, id={id}");
    Ok(())
}
