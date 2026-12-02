#include "remotescripting.h"

using namespace BinaryNinja;
using namespace std;

namespace {
	string TakeString(char* value)
	{
		string result = value ? value : "{}";
		BNFreeString(value);
		return result;
	}
}  // namespace


void ScriptingExecution::SetCallbacks(ScriptingInstance* instance, BNScriptingExecutionCallbacks* callbacks)
{
	BNSetScriptingExecutionCallbacks(instance->GetObject(), callbacks);
}


BNScriptingProviderExecuteResult ScriptingExecution::ExecuteBlock(ScriptingInstance* instance, const string& code)
{
	return BNExecuteScriptingBlock(instance->GetObject(), code.c_str());
}


void ScriptingExecution::Complete(ScriptingInstance* instance, bool success, bool cancelled)
{
	BNNotifyScriptingExecutionComplete(instance->GetObject(), success, cancelled);
}


ScriptingSession::ScriptingSession(uint64_t id) : m_id(id) {}


ScriptingSession::ScriptingSession(ScriptingInstance* instance, const string& name) :
	m_id(BNAdoptScriptingInstance(instance->GetObject(), name.c_str()))
{}


Ref<ScriptingInstance> ScriptingSession::GetInstance() const
{
	auto instance = BNGetScriptingSessionInstance(m_id);
	return instance ? new CoreScriptingInstance(instance) : nullptr;
}


string ScriptingSession::GetList()
{
	return TakeString(BNGetScriptingSessions());
}


string ScriptingSession::GetEvents(uint64_t after) const
{
	return TakeString(BNGetScriptingSessionEvents(m_id, after));
}


string ScriptingSession::GetExecutionResult(uint64_t execution, uint64_t after) const
{
	return TakeString(BNGetScriptingSessionExecutionResult(m_id, execution, after));
}


string ScriptingSession::Submit(
	const string& source, const string& mode, const string& origin, const string& requestId) const
{
	return TakeString(BNSubmitScriptingSession(m_id, source.c_str(), mode.c_str(), origin.c_str(), requestId.c_str()));
}


bool ScriptingSession::CancelExecution(uint64_t execution) const
{
	return BNCancelScriptingSessionExecution(m_id, execution);
}


string ScriptingSession::GetContexts()
{
	return TakeString(BNGetScriptingContexts());
}


bool ScriptingSession::BindContext(uint64_t context, bool follow) const
{
	return BNBindScriptingSessionContext(m_id, context, follow);
}


bool ScriptingSession::Terminate() const
{
	return BNTerminateScriptingSession(m_id);
}


ScriptingSessionListener::ScriptingSessionListener(function<void(uint64_t)> callback) : m_callback(std::move(callback))
{
	BNScriptingSessionListener listener {this, SessionChanged};
	m_id = BNRegisterScriptingSessionListener(&listener);
}


ScriptingSessionListener::~ScriptingSessionListener()
{
	BNUnregisterScriptingSessionListener(m_id);
}


void ScriptingSessionListener::SessionChanged(void* context, uint64_t session)
{
	static_cast<ScriptingSessionListener*>(context)->m_callback(session);
}


uint64_t ScriptingContext::Update(uint64_t id, const string& name, BinaryView* view, Function* function,
	BasicBlock* block, uint64_t address, uint64_t selectionBegin, uint64_t selectionEnd, bool active)
{
	return BNUpdateScriptingContext(id, name.c_str(), view ? view->GetObject() : nullptr,
		function ? function->GetObject() : nullptr, block ? block->GetObject() : nullptr, address, selectionBegin,
		selectionEnd, active);
}


void ScriptingContext::Remove(uint64_t id)
{
	BNRemoveScriptingContext(id);
}


void ScriptingContext::ReleaseForView(BinaryView* view)
{
	BNReleaseScriptingContextsForView(view->GetObject());
}


bool RemoteScriptingServer::Start(uint16_t port)
{
	return BNStartRemoteScriptingServer(port);
}


void RemoteScriptingServer::Stop()
{
	BNStopRemoteScriptingServer();
}


uint64_t RemoteScriptingServer::RegisterInstance(ScriptingInstance* instance)
{
	return BNRegisterRemoteScriptingInstance(instance->GetObject());
}


void RemoteScriptingServer::UnregisterInstance(uint64_t session)
{
	BNUnregisterRemoteScriptingInstance(session);
}


bool RemoteScriptingServer::IsRegistered(uint64_t session)
{
	return BNIsScriptingInstanceRemote(session);
}


string RemoteScriptingServer::GetInfo()
{
	return TakeString(BNGetRemoteScriptingServerInfo());
}
