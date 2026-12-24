use frida::{DeviceManager, DeviceType, ErrorKind};
use std::time::Duration;

fn main() -> Result<(), frida::Error> {
    let manager = DeviceManager::new()?;

    // Get the first USB device. Without a timeout this waits for one to be attached,
    // for ever if none is.
    let timeout = Duration::from_secs(5);
    let device = match manager.get_device_by_type(DeviceType::Usb, Some(timeout), None) {
        Ok(device) => device,
        // What frida-core reports when the time is up: "Device not found".
        Err(error) if error.kind() == ErrorKind::InvalidArgument => {
            println!("no USB device appeared within {timeout:?}");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    println!(
        "found {} with type: {}",
        device.name(),
        device.device_type()
    );

    // Get the device's id, and use it to obtain the device by its id.
    let device_id = device.id();
    let device = manager.get_device_by_id(&device_id, Some(timeout), None)?;
    println!("found {} with id: {}", device.name(), device.id());
    Ok(())
}
