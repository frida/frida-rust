use frida::{Frida, Message, RpcCall};
use serde_json::json;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static FRIDA: LazyLock<Frida> = LazyLock::new(|| unsafe { Frida::obtain() });

fn main() {
    let device_manager = frida::DeviceManager::obtain(&FRIDA);
    let local_device = device_manager.get_local_device();

    if let Ok(device) = local_device {
        println!("[*] Frida version: {}", frida::Frida::version());
        println!("[*] Device name: {}", device.get_name());

        // Attach to the program
        let session = device.attach(0).unwrap();

        let script_source = r#"
            rpc.exports = {
                // Sleeps for `secs` seconds and returns how long it actually
                // slept. Returning a Promise makes Frida send the rpc reply
                // only when the promise resolves, so the script stays free to
                // run other calls while this one is waiting.
                sleep: function (secs) {
                    var start = Date.now();
                    console.log("sleep(" + secs + ") started");
                    return new Promise(function (resolve) {
                        setTimeout(function () {
                            var took = (Date.now() - start) / 1000;
                            console.log("sleep(" + secs + ") finished, took " + took.toFixed(2) + " s");
                            resolve(took);
                        }, secs * 1000);
                    });
                }
            };
        "#;

        let mut script_option = frida::ScriptOption::default();
        let mut script = match session.create_script(script_source, &mut script_option) {
            Ok(s) => s,
            Err(err) => {
                println!("{}", err);
                return;
            }
        };

        let msg_handler = script.handle_message(Handler);
        if let Err(err) = msg_handler {
            panic!("{:?}", err);
        }

        script.load().unwrap();
        println!("[*] Script loaded.");

        let start = Instant::now();

        // Fire three calls of different lengths. Unlike `call`, `call_async`
        // returns right away with an `RpcCall` handle, so all three run in the
        // script at the same time instead of one after the other.
        let call_3 = script
            .exports
            .call_async("sleep", Some(json!([3])))
            .unwrap();
        println!(
            "[*] sleep(3)   sent, call_async returned in {:.4} s",
            start.elapsed().as_secs_f64()
        );

        let call_2 = script
            .exports
            .call_async("sleep", Some(json!([2])))
            .unwrap();
        println!(
            "[*] sleep(2)   sent, call_async returned in {:.4} s",
            start.elapsed().as_secs_f64()
        );

        let call_half = script
            .exports
            .call_async("sleep", Some(json!([0.5])))
            .unwrap();
        println!(
            "[*] sleep(0.5) sent, call_async returned in {:.4} s",
            start.elapsed().as_secs_f64()
        );
        println!("[*] All three sleeps are now running concurrently in the script.");

        // Poll each handle with `try_recv` so the results are reported in the
        // order they actually finish (0.5 s, then 2 s, then 3 s) and not in
        // the order they were sent. A blocking `call` would have printed
        // 3 s, 2 s, 0.5 s in that same sent order, one after the other.
        //
        // `RpcCall` also offers `wait()` (blocking) and `wait_timeout()`;
        // a handle can be moved to another thread and waited on there.
        let mut calls: Vec<(&str, Option<RpcCall>)> = vec![
            ("sleep(3)", Some(call_3)),
            ("sleep(2)", Some(call_2)),
            ("sleep(0.5)", Some(call_half)),
        ];

        let mut resolved = 0;
        while resolved < calls.len() {
            for (name, handle) in calls.iter_mut() {
                let Some(call) = handle else { continue };
                let Some(result) = call.try_recv() else {
                    continue;
                };

                let slept = result.unwrap().unwrap();
                println!(
                    "[+] {} reply received (t = {:.2} s), the script slept for {} s",
                    name,
                    start.elapsed().as_secs_f64(),
                    slept
                );
                *handle = None;
                resolved += 1;
            }

            if resolved < calls.len() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        println!(
            "[*] Total wall time: {:.2} s. Sequential blocking calls would have taken 5.5 s.",
            start.elapsed().as_secs_f64()
        );

        script.unload().unwrap();
        println!("[*] Script unloaded");

        session.detach().unwrap();
        println!("[*] Session detached");
    }

    println!("Exiting...");
}

struct Handler;

impl frida::ScriptHandler for Handler {
    fn on_message(&mut self, message: Message, _data: Option<Vec<u8>>) {
        match message {
            frida::Message::Log(msg) => println!("[*] {:?}: {:?}", msg.level, msg.payload),
            _ => println!("{:?}", message),
        }
    }
}
