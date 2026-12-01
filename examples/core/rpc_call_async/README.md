Example showing how to use `script.exports.call_async` to call exported JavaScript functions
without blocking the Rust side.

The script exports a `sleep(secs)` function that returns a `Promise`, so several calls can be
running in the script at the same time. Rust sends a 3 s call, a 2 s call, and a 0.5 s call
back to back. `call_async` returns an `RpcCall` handle immediately for each one, and then
polls the handles with `try_recv`.

Because the calls overlap, the replies arrive in completion order (0.5 s, 2 s, 3 s) and the
whole run takes about 3 seconds instead of the 5.5 seconds that sequential blocking `call`s
would take.

Once ran you should expect an output similar to the next one:

```
[*] Frida version: 17.19.0
[*] Device name: Local System
[*] Script loaded.
[*] sleep(3)   sent, call_async returned in 0.0001 s
[*] sleep(2)   sent, call_async returned in 0.0001 s
[*] sleep(0.5) sent, call_async returned in 0.0003 s
[*] All three sleeps are now running concurrently in the script.
[*] Info: "sleep(3) started"
[*] Info: "sleep(2) started"
[*] Info: "sleep(0.5) started"
[*] Info: "sleep(0.5) finished, took 0.51 s"
[+] sleep(0.5) reply received (t = 0.55 s), the script slept for 0.509 s
[*] Info: "sleep(2) finished, took 2.01 s"
[+] sleep(2) reply received (t = 2.01 s), the script slept for 2.012 s
[*] Info: "sleep(3) finished, took 3.01 s"
[+] sleep(3) reply received (t = 3.02 s), the script slept for 3.012 s
[*] Total wall time: 3.02 s. Sequential blocking calls would have taken 5.5 s.
[*] Script unloaded
[*] Session detached
Exiting...
```
