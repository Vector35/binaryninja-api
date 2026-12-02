//! Persistent core scripting sessions and HTTP publication.
use crate::rc::Ref;
use crate::scripting_provider::ScriptingInstance;
use crate::string::{BnString, IntoCStr};
use binaryninjacore_sys::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptingSession(pub u64);

impl ScriptingSession {
    pub fn adopt(instance: &ScriptingInstance, name: &str) -> Option<Self> {
        let name = name.to_cstr();
        let id = unsafe { BNAdoptScriptingInstance(instance.as_raw(), name.as_ptr()) };
        (id != 0).then_some(Self(id))
    }

    pub fn list_json() -> String {
        unsafe { BnString::into_string(BNGetScriptingSessions()) }
    }

    pub fn events_json(&self, after: u64) -> String {
        unsafe { BnString::into_string(BNGetScriptingSessionEvents(self.0, after)) }
    }

    /// Nonblocking execution status/output, with a cursor and explicit retention gaps.
    pub fn execution_result_json(&self, execution: u64, after: u64) -> String {
        unsafe {
            BnString::into_string(BNGetScriptingSessionExecutionResult(
                self.0, execution, after,
            ))
        }
    }

    pub fn submit_json(&self, source: &str, mode: &str, request_id: &str) -> String {
        let source = source.to_cstr();
        let mode = mode.to_cstr();
        let request_id = request_id.to_cstr();
        unsafe {
            BnString::into_string(BNSubmitScriptingSession(
                self.0,
                source.as_ptr(),
                mode.as_ptr(),
                c"local".as_ptr(),
                request_id.as_ptr(),
            ))
        }
    }

    /// Request interruption of the named execution. Check its result for the final status.
    pub fn cancel(&self, execution: u64) -> bool {
        unsafe { BNCancelScriptingSessionExecution(self.0, execution) }
    }

    pub fn instance(&self) -> Option<Ref<ScriptingInstance>> {
        let handle = unsafe { BNGetScriptingSessionInstance(self.0) };
        (!handle.is_null()).then(|| unsafe { Ref::new(ScriptingInstance::from_raw(handle)) })
    }

    pub fn contexts_json() -> String {
        unsafe { BnString::into_string(BNGetScriptingContexts()) }
    }

    pub fn bind_context(&self, context: u64, follow: bool) -> bool {
        unsafe { BNBindScriptingSessionContext(self.0, context, follow) }
    }

    pub fn terminate(&self) -> bool {
        unsafe { BNTerminateScriptingSession(self.0) }
    }
}

pub struct RemoteScriptingServer;

impl RemoteScriptingServer {
    pub fn start(port: u16) -> bool {
        unsafe { BNStartRemoteScriptingServer(port) }
    }

    pub fn stop() {
        unsafe { BNStopRemoteScriptingServer() }
    }

    pub fn info_json() -> String {
        unsafe { BnString::into_string(BNGetRemoteScriptingServerInfo()) }
    }

    pub fn register_instance(instance: &ScriptingInstance) -> Option<ScriptingSession> {
        let id = unsafe { BNRegisterRemoteScriptingInstance(instance.as_raw()) };
        (id != 0).then_some(ScriptingSession(id))
    }

    pub fn unregister_instance(session: ScriptingSession) {
        unsafe { BNUnregisterRemoteScriptingInstance(session.0) }
    }

    pub fn is_registered(session: ScriptingSession) -> bool {
        unsafe { BNIsScriptingInstanceRemote(session.0) }
    }
}
