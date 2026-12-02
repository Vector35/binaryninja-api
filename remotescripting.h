#pragma once

#include "binaryninjaapi.h"
#include <functional>
#include <string>

namespace BinaryNinja {
	// Install callbacks before publishing the instance. Their context must remain
	// alive for the lifetime of the instance.
	class ScriptingExecution
	{
	public:
		static void SetCallbacks(ScriptingInstance* instance, BNScriptingExecutionCallbacks* callbacks);
		static BNScriptingProviderExecuteResult ExecuteBlock(ScriptingInstance* instance, const std::string& code);
		static void Complete(ScriptingInstance* instance, bool success, bool cancelled = false);
	};

	// Sessions retain their interpreter independently of console widgets and HTTP.
	class ScriptingSession
	{
		uint64_t m_id;

	public:
		explicit ScriptingSession(uint64_t id);
		ScriptingSession(ScriptingInstance* instance, const std::string& name);

		uint64_t GetId() const { return m_id; }
		Ref<ScriptingInstance> GetInstance() const;
		static std::string GetList();
		std::string GetEvents(uint64_t after = 0) const;
		std::string GetExecutionResult(uint64_t execution, uint64_t after = 0) const;
		std::string Submit(const std::string& source, const std::string& mode = "block",
			const std::string& origin = "local", const std::string& requestId = "") const;
		bool CancelExecution(uint64_t execution) const;
		static std::string GetContexts();
		bool BindContext(uint64_t context, bool follow = false) const;
		bool Terminate() const;
	};

	// Unregistration synchronizes with in-flight callbacks. Destroy the listener
	// before destroying any state captured by its callback. Callbacks may run on
	// provider threads and must marshal UI work to the main thread. They must
	// not add or remove listeners synchronously.
	class ScriptingSessionListener
	{
		std::function<void(uint64_t)> m_callback;
		uint64_t m_id;
		static void SessionChanged(void* context, uint64_t session);

	public:
		explicit ScriptingSessionListener(std::function<void(uint64_t)> callback);
		~ScriptingSessionListener();
		ScriptingSessionListener(const ScriptingSessionListener&) = delete;
		ScriptingSessionListener& operator=(const ScriptingSessionListener&) = delete;
	};

	class ScriptingContext
	{
	public:
		static uint64_t Update(uint64_t id, const std::string& name, BinaryView* view = nullptr,
			Function* function = nullptr, BasicBlock* block = nullptr, uint64_t address = 0,
			uint64_t selectionBegin = 0, uint64_t selectionEnd = 0, bool active = false);
		static void Remove(uint64_t id);
		static void ReleaseForView(BinaryView* view);
	};

	class RemoteScriptingServer
	{
	public:
		static bool Start(uint16_t port = 0);
		static void Stop();
		static uint64_t RegisterInstance(ScriptingInstance* instance);
		static void UnregisterInstance(uint64_t session);
		static bool IsRegistered(uint64_t session);
		static std::string GetInfo();
	};
}  // namespace BinaryNinja
