/*
 * Copyright © 2022 Jean Marchand
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

use frida_sys::{
    _FridaScript, _GBytes, FridaScriptOptions, g_bytes_get_data, g_bytes_new, g_bytes_unref, gsize,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::{cell::RefCell, marker::PhantomData, rc::Rc};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr::null_mut,
};

use crate::{Error, Result};

/// Represents a Frida message
#[derive(Deserialize, Debug)]
#[serde(tag = "type")]
#[serde(rename_all = "lowercase")]
pub enum Message {
    /// Message of type "send"
    Send(MessageSend),
    /// Message of type "log"
    Log(MessageLog),
    /// Message of type "error"
    Error(MessageError),
    /// Any other type of message.
    Other(Value),
}

/// Send Message.
#[derive(Deserialize, Debug)]
pub struct MessageSend {
    /// Payload of a Send Message.
    pub payload: Value,
}

/// Log Message.
#[derive(Deserialize, Debug)]
pub struct MessageLog {
    /// Log Level.
    pub level: MessageLogLevel,
    /// Payload of a Message Log.
    pub payload: String,
}

/// Error message.
/// This message is sent when a JavaScript runtime error occurs, such as a misspelled word.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageError {
    /// Error description.
    pub description: String,
    /// Stack trace string.
    pub stack: String,
    /// Script file name that failed.
    pub file_name: String,
    /// Line number with the error.
    pub line_number: usize,
    /// Column number with the error.
    pub column_number: usize,
}

/// Represents a Message Log Level Types.
/// Used by `MessageLog._level`
#[derive(Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum MessageLogLevel {
    /// Indicates an informal message.
    Info,
    /// Represents a debugging message.
    Debug,
    /// Signifies a warning message.
    Warning,
    /// Represents an error message.
    Error,
}

// PATCH (frida-rust#189): user_data is `*mut CallbackHandler` (set by
// handle_message). The pre-patch code cast it to `*mut I` and called
// I::on_message on garbage memory; that only worked when I was a ZST.
// Route through cb.script_handler (where handle_message actually stored
// the boxed trait object) instead. The `I` type parameter is now unused
// but kept so monomorphization still produces a distinct fn pointer per
// handler type, matching the original ABI.
unsafe extern "C" fn call_on_message<I: ScriptHandler>(
    _script_ptr: *mut _FridaScript,
    message: *const i8,
    data: *const frida_sys::_GBytes,
    user_data: *mut c_void,
) {
    unsafe {
        let _ = std::marker::PhantomData::<I>;

        let c_msg = CStr::from_ptr(message as *const c_char)
            .to_str()
            .unwrap_or_default();

        let formatted_msg: Message = serde_json::from_str(c_msg).unwrap_or_else(|err| {
            Message::Other(serde_json::json!({
                "error": err.to_string(),
                "data": c_msg
            }))
        });

        let callback_handler: *mut CallbackHandler = user_data as _;
        let cb = match callback_handler.as_mut() {
            Some(cb) => cb,
            None => return,
        };

        match formatted_msg {
            Message::Send(ref msg)
                if msg.payload.get(0).and_then(|v| v.as_str()) == Some("frida:rpc") =>
            {
                dispatch_rpc_reply(&cb.pending, formatted_msg);
            }
            _ => {
                // Retrieve extra message data, if any.
                let data_vec = if data.is_null() {
                    None
                } else {
                    let mut raw_data_size: gsize = 0;
                    let raw_data: *const u8 = g_bytes_get_data(
                        // Cast to mut should be safe, as this function doesn't modify the data.
                        data as *mut _GBytes,
                        std::ptr::from_mut(&mut raw_data_size),
                    ) as *const u8;
                    if raw_data_size == 0 || raw_data.is_null() {
                        None
                    } else {
                        // Copy to a vector to avoid potential lifetime issues.
                        Some(
                            std::slice::from_raw_parts(raw_data, raw_data_size.try_into().unwrap())
                                .to_vec(),
                        )
                    }
                };

                if let Some(handler) = cb.script_handler.as_deref_mut() {
                    handler.on_message(formatted_msg, data_vec);
                }
            }
        }
    }
}

/// Hands an rpc reply to the call waiting for it, matched by request id.
/// Replies for calls nobody waits for anymore are dropped.
/// Runs on the C message-signal thread, so it must never panic: a poisoned
/// lock is recovered instead of unwound.
pub(crate) fn dispatch_rpc_reply(pending: &PendingMap, message: Message) {
    let id = match &message {
        Message::Send(msg) => msg.payload.get(1).and_then(|v| v.as_u64()),
        _ => None,
    };
    let Some(id) = id else {
        return;
    };

    if let Some(sender) = lock_pending(pending).remove(&id) {
        // A send error means the caller dropped its handle between
        // registration and this reply; the reply is simply dropped with
        // the sender.
        let _ = sender.send(parse_rpc_reply(message));
    }
}

/// Called when the script is destroyed. Fails all waiting calls with
/// [`Error::ScriptDestroyed`]. Runs on a GLib thread, so it must not panic.
///
/// Signal signature: `void destroyed(FridaScript*, gpointer user_data)`.
/// `user_data` is the pointer from `Arc::into_raw` on the pending map.
pub(crate) unsafe extern "C" fn on_script_destroyed(
    _script_ptr: *mut _FridaScript,
    user_data: *mut c_void,
) {
    unsafe {
        let Some(pending) = (user_data as *const Mutex<PendingCalls>).as_ref() else {
            return;
        };
        lock_pending(pending).mark_destroyed();
    }
}

/// Releases the `Arc` reference given to GLib as `user_data`.
/// The cast must match the type passed to `Arc::into_raw`.
pub(crate) unsafe extern "C" fn release_pending(
    user_data: *mut c_void,
    _closure: *mut frida_sys::GClosure,
) {
    unsafe {
        if !user_data.is_null() {
            drop(Arc::from_raw(user_data as *const Mutex<PendingCalls>));
        }
    }
}

/// Connects the `destroyed` signal so waiting calls fail instead of
/// hanging when the script goes away.
///
/// Called once when the script is created. The connection, and the
/// reference it holds, are freed together with the script object.
fn connect_destroyed_signal(script_ptr: *mut _FridaScript, pending: &PendingMap) {
    let signal = CString::new("destroyed").expect("signal name contains no NUL");
    let user_data = Arc::into_raw(pending.clone()) as *mut c_void;

    unsafe {
        let callback = Some(std::mem::transmute::<
            *mut std::ffi::c_void,
            unsafe extern "C" fn(),
        >(on_script_destroyed as *mut c_void));

        frida_sys::g_signal_connect_data(
            script_ptr as _,
            signal.as_ptr(),
            callback,
            user_data,
            Some(release_pending),
            0,
        )
    };
}

/// Represents a script signal handler.
pub trait ScriptHandler {
    /// Handler called when a message is shared from JavaScript to Rust.
    fn on_message(&mut self, message: Message, data: Option<Vec<u8>>);
}

/// Represents a Frida script.
pub struct Script<'a> {
    script_ptr: *mut _FridaScript,
    rpc_id_counter: Rc<RefCell<usize>>,
    callback_handler: Rc<RefCell<CallbackHandler>>,
    ///Exports of the script.
    pub exports: Exports<'a>,
    phantom: PhantomData<&'a _FridaScript>,
}

/// This represents the exports of the script.
pub struct Exports<'a> {
    script_ptr: *mut _FridaScript,
    rpc_id_counter: Rc<RefCell<usize>>,
    callback_handler: Rc<RefCell<CallbackHandler>>,
    phantom: PhantomData<&'a _FridaScript>,
}

impl Exports<'_> {
    fn inc_id(&mut self) -> usize {
        let mut counter_borrow = self.rpc_id_counter.borrow_mut();
        *counter_borrow += 1;
        *counter_borrow
    }
}

impl<'a> Script<'a> {
    pub(crate) fn from_raw(script_ptr: *mut _FridaScript) -> Script<'a> {
        let rpc_counter = Rc::new(RefCell::new(0));
        let handler = Rc::new(RefCell::new(CallbackHandler::new()));

        // Exactly one destroyed-signal connection per script, made here so
        // repeated load() calls cannot stack handlers.
        connect_destroyed_signal(script_ptr, &handler.borrow().pending);

        Script {
            script_ptr,
            phantom: PhantomData,
            rpc_id_counter: rpc_counter.clone(),
            callback_handler: handler.clone(),
            exports: Exports {
                script_ptr,
                phantom: PhantomData,
                rpc_id_counter: rpc_counter,
                callback_handler: handler,
            },
        }
    }

    /// Loads the script into the process.
    pub fn load(&self) -> Result<()> {
        let mut error: *mut frida_sys::GError = std::ptr::null_mut();
        unsafe { frida_sys::frida_script_load_sync(self.script_ptr, null_mut(), &mut error) };

        if error.is_null() {
            Ok(())
        } else {
            Err(Error::LoadingFailed)
        }
    }

    /// Unloads the script from the process.
    pub fn unload(&self) -> Result<()> {
        let mut error: *mut frida_sys::GError = std::ptr::null_mut();
        unsafe { frida_sys::frida_script_unload_sync(self.script_ptr, null_mut(), &mut error) };

        if error.is_null() {
            Ok(())
        } else {
            Err(Error::UnloadingFailed)
        }
    }

    /// Handles the `message` signal for the script and wraps into [`ScriptHandler`].
    ///
    /// # Example
    ///
    /// ```
    /// use frida::ScriptHandler;
    ///
    /// struct Handler;
    ///
    /// impl ScriptHandler for Handler {
    ///     fn on_message(&mut self, message: frida::Message, data: Option<Vec<u8>>) {
    ///         println!("Message: {:?}", message);
    ///         println!("Data: {:?}", data);
    ///     }
    /// }
    /// ```
    pub fn handle_message<I: ScriptHandler + 'static>(&mut self, handler: I) -> Result<()> {
        let message = CString::new("message").map_err(|_| Error::CStringFailed)?;
        let mut borrowed_callback_handler = self.callback_handler.borrow_mut();
        (*borrowed_callback_handler).add_handler(handler);
        let user_data =
            (&(*borrowed_callback_handler) as *const _ as *mut CallbackHandler) as *mut c_void;
        unsafe {
            let callback = Some(std::mem::transmute::<
                *mut std::ffi::c_void,
                unsafe extern "C" fn(),
            >(call_on_message::<I> as *mut c_void));

            frida_sys::g_signal_connect_data(
                self.script_ptr as _,
                message.as_ptr(),
                callback,
                user_data,
                None,
                0,
            )
        };

        Ok(())
    }

    /// Post a JSON-encoded message to the script with optional binary data
    ///
    /// NOTE: `message` must be valid JSON otherwise the script will throw a SyntaxError
    pub fn post<S: AsRef<str>>(&self, message: S, data: Option<&[u8]>) -> Result<()> {
        let message = CString::new(message.as_ref()).map_err(|_| Error::CStringFailed)?;

        unsafe {
            let g_data = if let Some(data) = data {
                g_bytes_new(data.as_ptr() as _, data.len() as _)
            } else {
                std::ptr::null_mut()
            };
            frida_sys::frida_script_post(self.script_ptr as _, message.as_ptr() as _, g_data);
            g_bytes_unref(g_data);
        }

        Ok(())
    }

    fn inc_id(&mut self) -> usize {
        let mut counter_borrow = self.rpc_id_counter.borrow_mut();
        *counter_borrow += 1;
        *counter_borrow
    }

    /// Lists the functions exported by the script.
    ///
    /// Returns [`Error::ScriptDestroyed`] if the script is gone.
    pub fn list_exports(&mut self) -> Result<Vec<String>> {
        let id = self.inc_id();

        let json_req = {
            let name = "frida:rpc".into();
            let rpc_type = "list".into();
            let rpc_function = Value::Null;
            let args = Value::Null;

            let rpc_query: [Value; 5] = [name, id.into(), rpc_type, rpc_function, args];

            serde_json::to_string(&rpc_query).unwrap()
        };

        // Same pending flow as call_async: the "list" reply carries this
        // id and is resolved through the map. Fails with ScriptDestroyed
        // if the script is already gone.
        let (tx, rx) = channel();
        let pending = self.callback_handler.borrow().pending.clone();
        lock_pending(&pending).register(id as u64, tx)?;

        // A failed post must not leave the registration behind.
        if let Err(err) = self.post(&json_req, None) {
            lock_pending(&pending).remove(&(id as u64));
            return Err(err);
        }

        // Historical behavior for a non-conforming reply: anything that
        // does not resolve to a list yields an empty list. Real errors
        // (e.g. the script being destroyed) are propagated.
        match rx.recv() {
            Ok(Ok(Some(Value::Array(arr)))) => Ok(arr
                .iter()
                .map(|i| i.as_str().unwrap_or("").to_string())
                .collect()),
            Ok(Err(err)) => Err(err),
            _ => Ok(Vec::new()),
        }
    }
}

impl Exports<'_> {
    /// Calls an exported function of the script and waits for its result.
    ///
    /// Blocks until the script replies. To avoid blocking, use [`Exports::call_async`].
    pub fn call(&mut self, function_name: &str, args: Option<Value>) -> Result<Option<Value>> {
        self.call_async(function_name, args)?.wait()
    }

    /// Sends a call to an exported function of the script and returns right away.
    ///
    /// The request is sent once. Use the returned [`RpcCall`] to get the result.
    /// Several calls can be running at the same time.
    pub fn call_async(&mut self, function_name: &str, args: Option<Value>) -> Result<RpcCall> {
        let id = self.inc_id();

        let json_req: String = {
            let name = "frida:rpc";
            let rpc_type = "call";

            let args: String = match args {
                Some(a) => serde_json::to_string(&a).unwrap(),
                None => "[]".into(),
            };

            format!("[\"{name}\", {id}, \"{rpc_type}\", \"{function_name}\", {args}]",)
        };

        let message = CString::new(json_req.as_str()).map_err(|_| Error::CStringFailed)?;

        // Register the reply channel before posting: once the request is posted, the reply can arrive at any moment and is resolved
        // through the pending map. Fails with ScriptDestroyed if the script is already gone.
        let (tx, rx) = channel();
        let pending = self.callback_handler.borrow().pending.clone();
        lock_pending(&pending).register(id as u64, tx)?;

        unsafe {
            let g_data = std::ptr::null_mut();
            frida_sys::frida_script_post(self.script_ptr as _, message.as_ptr() as _, g_data);
            g_bytes_unref(g_data);
        }

        Ok(RpcCall::from_parts(id as u64, rx, pending))
    }
}

/// A call that was sent to the script and is waiting for its result.
///
/// It can be moved to another thread and waited on there. Each call has
/// one result: once it has been taken, further waits return
/// [`Error::RpcReplyConsumed`].
///
/// Dropping or cancelling it does not stop the function in the script. It
/// only stops waiting for the result.
pub struct RpcCall {
    id: u64,
    rx: Receiver<Result<Option<Value>>>,
    pending: PendingMap,
}

impl Drop for RpcCall {
    /// Unregisters the call so a late reply is discarded by the message callback.
    fn drop(&mut self) {
        lock_pending(&self.pending).remove(&self.id);
    }
}

impl RpcCall {
    /// Builds a handle from its parts. The reply channel must already be
    /// registered in the pending map under `id` (see `call_async`); the
    /// white-box tests use this to build one without a live script.
    pub(crate) fn from_parts(
        id: u64,
        rx: Receiver<Result<Option<Value>>>,
        pending: PendingMap,
    ) -> Self {
        Self { id, rx, pending }
    }

    /// Block until the reply arrives.
    pub fn wait(self) -> Result<Option<Value>> {
        match self.rx.recv() {
            Ok(result) => result,
            Err(_) => Err(Error::RpcReplyConsumed),
        }
    }

    /// Waits for the result for at most `timeout`.
    ///
    /// On [`Error::RpcTimeout`] the call is still running. Call this again to
    /// keep waiting.
    pub fn wait_timeout(&self, timeout: std::time::Duration) -> Result<Option<Value>> {
        match self.rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Error::RpcTimeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(Error::RpcReplyConsumed),
        }
    }

    /// Checks for the result without waiting. Returns `None` if it is not
    /// ready yet.
    pub fn try_recv(&self) -> Option<Result<Option<Value>>> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err(Error::RpcReplyConsumed)),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
        }
    }

    /// Stops waiting for the result. A reply that arrives later is ignored.
    ///
    /// The function keeps running in the script.
    pub fn cancel(self) {}
}

/// Turns one rpc reply message into the result of the call.
pub(crate) fn parse_rpc_reply(rpc_result: Message) -> Result<Option<Value>> {
    match rpc_result {
        Message::Send(r) => {
            if r.payload.get(2).and_then(|v| v.as_str()) == Some("ok") {
                let returns = match r.payload.get(3) {
                    Some(v) => v.clone(),
                    None => return Err(Error::RpcUnexpectedMessage),
                };

                match returns {
                    Value::Null => Ok(None),
                    _ => Ok(Some(returns)),
                }
            } else {
                let err_msg = r
                    .payload
                    .get(3)
                    .and_then(|v| v.as_str())
                    .unwrap_or("RPC call failed. Result is not ok and no error message provided.")
                    .to_string();
                Err(Error::RpcJsError { message: err_msg })
            }
        }
        _ => Err(Error::RpcUnexpectedMessage),
    }
}

impl Drop for Script<'_> {
    fn drop(&mut self) {
        unsafe { frida_sys::frida_unref(self.script_ptr as _) }
    }
}

/// The JavaScript runtime of Frida.
pub enum ScriptRuntime {
    /// Default Frida runtime.
    Default,
    /// QuickJS runtime.
    QJS,
    /// Google V8 runtime.
    V8,
}

impl From<ScriptRuntime> for frida_sys::FridaScriptRuntime {
    fn from(runtime: ScriptRuntime) -> Self {
        match runtime {
            ScriptRuntime::Default => frida_sys::FridaScriptRuntime_FRIDA_SCRIPT_RUNTIME_DEFAULT,
            ScriptRuntime::QJS => frida_sys::FridaScriptRuntime_FRIDA_SCRIPT_RUNTIME_QJS,
            ScriptRuntime::V8 => frida_sys::FridaScriptRuntime_FRIDA_SCRIPT_RUNTIME_V8,
        }
    }
}

/// Represents options passed to the Frida script registrar.
pub struct ScriptOption {
    ptr: *mut FridaScriptOptions,
}

impl ScriptOption {
    /// Create a new set of script options.
    pub fn new() -> Self {
        let ptr = unsafe { frida_sys::frida_script_options_new() };
        Self { ptr }
    }

    /// Get the name of the script.
    pub fn get_name(&self) -> &'static str {
        let name = unsafe { CStr::from_ptr(frida_sys::frida_script_options_get_name(self.ptr)) };
        name.to_str().unwrap_or_default()
    }

    /// Set the name of the script.
    pub fn set_name(self, name: &str) -> Self {
        unsafe { frida_sys::frida_script_options_set_name(self.ptr, name.as_ptr() as _) };
        self
    }

    /// Set the runtime of the script.
    pub fn set_runtime(self, runtime: ScriptRuntime) -> Self {
        unsafe { frida_sys::frida_script_options_set_runtime(self.ptr, runtime.into()) };
        self
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut FridaScriptOptions {
        self.ptr
    }
}

impl Default for ScriptOption {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ScriptOption {
    fn drop(&mut self) {
        unsafe {
            frida_sys::g_clear_object(
                &mut self.ptr as *mut *mut frida_sys::_FridaScriptOptions as _,
            )
        }
    }
}

/// Sends the result to the waiting call.
type PendingReplySender = Sender<Result<Option<Value>>>;

/// Calls that were sent and are waiting for a reply, shared between the
/// thread that sends and the GLib threads that receive.
pub(crate) type PendingMap = Arc<Mutex<PendingCalls>>;

/// The waiting calls, plus a flag set once the script is destroyed. Both
/// sit behind one lock, so a call made during teardown cannot be missed.
#[derive(Default)]
pub(crate) struct PendingCalls {
    pub(crate) destroyed: bool,
    pub(crate) map: HashMap<u64, PendingReplySender>,
}

impl PendingCalls {
    /// Adds a waiting call. Fails with [`Error::ScriptDestroyed`] if the
    /// script is already destroyed.
    pub(crate) fn register(&mut self, id: u64, sender: PendingReplySender) -> Result<()> {
        if self.destroyed {
            return Err(Error::ScriptDestroyed);
        }
        self.map.insert(id, sender);
        Ok(())
    }

    pub(crate) fn remove(&mut self, id: &u64) -> Option<PendingReplySender> {
        self.map.remove(id)
    }

    /// Marks the script destroyed and resolves every waiter with
    /// [`Error::ScriptDestroyed`]: no reply can ever arrive anymore.
    pub(crate) fn mark_destroyed(&mut self) {
        self.destroyed = true;
        for (_, sender) in self.map.drain() {
            let _ = sender.send(Err(Error::ScriptDestroyed));
        }
    }
}

/// Locks the pending-calls map, even if another thread panicked while holding it.
///
/// This must never panic, because it is called from GLib signal callbacks
/// (unwinding through C frames is undefined behavior) and from
/// `Drop for RpcCall` (a panic there could abort the process).
pub(crate) fn lock_pending(
    pending: &Mutex<PendingCalls>,
) -> std::sync::MutexGuard<'_, PendingCalls> {
    match pending.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

struct CallbackHandler {
    pending: PendingMap,
    script_handler: Option<Box<dyn ScriptHandler>>,
}

impl CallbackHandler {
    fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(PendingCalls::default())),
            script_handler: None,
        }
    }

    fn add_handler<I: ScriptHandler + 'static>(&mut self, handler: I) {
        self.script_handler = Some(Box::from(handler));
    }
}
