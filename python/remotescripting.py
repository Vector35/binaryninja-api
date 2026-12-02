"""Persistent scripting sessions and the core-owned HTTP scripting server."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .basicblock import BasicBlock
    from .binaryview import BinaryView
    from .function import Function
    from .scriptingprovider import ScriptingInstance

from . import _binaryninjacore as core


class ScriptingSession:
    """A handle to a core-owned interpreter; dropping the handle does not stop it."""

    def __init__(self, instance: ScriptingInstance | None = None, name: str = "Console", session_id: int | None = None):
        if (instance is None) == (session_id is None):
            raise ValueError("Supply either an instance to adopt or an existing session_id")

        self.id = session_id if session_id is not None else core.BNAdoptScriptingInstance(instance.handle, name)
        if not self.id:
            raise RuntimeError("Unable to create scripting session")

    @staticmethod
    def list() -> list[dict[str, Any]]:
        return json.loads(core.BNGetScriptingSessions())

    def submit(self, source: str, mode: str = "block", request_id: str = "") -> dict[str, Any]:
        """Admit code without waiting for execution; variables persist between calls."""
        return json.loads(core.BNSubmitScriptingSession(self.id, source, mode, "local", request_id))

    def cancel(self, execution_id: int) -> bool:
        """Request interruption of an active execution. Use execution_result() to check the outcome."""
        return core.BNCancelScriptingSessionExecution(self.id, execution_id)

    def events(self, after: int = 0) -> dict[str, Any]:
        return json.loads(core.BNGetScriptingSessionEvents(self.id, after))

    def execution_result(self, execution_id: int, after: int = 0) -> dict[str, Any]:
        """Return a nonblocking status/output snapshot for one execution.

        Pass the previous result's cursor as ``after`` for incremental output.
        ``truncated`` reports lost output; ``expired_execution`` means the
        execution record is no longer retained. Local calls do not require remote
        registration. Use HTTP ``waitMs`` for asynchronous bounded waiting.
        """
        return json.loads(core.BNGetScriptingSessionExecutionResult(self.id, execution_id, after))

    @property
    def instance(self) -> ScriptingInstance | None:
        from .scriptingprovider import ScriptingInstance

        handle = core.BNGetScriptingSessionInstance(self.id)
        return ScriptingInstance(None, handle=handle) if handle else None

    @staticmethod
    def contexts() -> list[dict[str, Any]]:
        return json.loads(core.BNGetScriptingContexts())

    @staticmethod
    def update_context(
        name: str,
        view: BinaryView | None = None,
        context_id: int = 0,
        address: int = 0,
        function: Function | None = None,
        block: BasicBlock | None = None,
        selection_begin: int = 0,
        selection_end: int = 0,
        active: bool = False,
    ) -> int:
        """Publish a retained context snapshot; remove it when its owner closes."""
        return core.BNUpdateScriptingContext(
            context_id,
            name,
            view.handle if view else None,
            function.handle if function else None,
            block.handle if block else None,
            address,
            selection_begin,
            selection_end,
            active,
        )

    @staticmethod
    def remove_context(context_id: int) -> None:
        core.BNRemoveScriptingContext(context_id)

    def bind_context(self, context_id: int = 0, follow: bool = False) -> bool:
        return core.BNBindScriptingSessionContext(self.id, context_id, follow)

    def terminate(self) -> bool:
        """Request termination and return whether the session was found. Active work may finish asynchronously."""
        return core.BNTerminateScriptingSession(self.id)


class RemoteScriptingServer:
    """Publish selected sessions over the process-wide loopback HTTP listener."""

    @staticmethod
    def start(port: int = 0) -> dict[str, Any]:
        if not core.BNStartRemoteScriptingServer(port):
            raise RuntimeError(RemoteScriptingServer.info().get("error", "Server startup failed"))
        return RemoteScriptingServer.info()

    @staticmethod
    def stop() -> None:
        """Stop listening while preserving registered sessions and accepted work."""
        core.BNStopRemoteScriptingServer()

    @staticmethod
    def info() -> dict[str, Any]:
        return json.loads(core.BNGetRemoteScriptingServerInfo())

    @staticmethod
    def register_instance(instance: ScriptingInstance) -> ScriptingSession:
        session_id = core.BNRegisterRemoteScriptingInstance(instance.handle)
        if not session_id:
            raise RuntimeError("Unable to register scripting instance")
        return ScriptingSession(session_id=session_id)

    @staticmethod
    def unregister_instance(session: ScriptingSession) -> None:
        core.BNUnregisterRemoteScriptingInstance(session.id)

    @staticmethod
    def is_registered(session: ScriptingSession) -> bool:
        return core.BNIsScriptingInstanceRemote(session.id)
