# Remote Scripting

The scripting console and the HTTP scripting server use the same persistent
interpreter. Define a Python function in the console and call it remotely, or
filter analysis data remotely and inspect the resulting variables locally.

## Console instances

Click **+** after the last console tab to create an instance using that tab's
profile. The adjacent down arrow lists profiles, including **Python** and
**Remote Python**, and **Edit Profiles...**. With no tabs open, **+** uses the
default scripting provider's profile.

Each submitted command and its output appear in a separate block. Remote and
startup commands are labeled. Submitted code keeps its `>>>` / `...` prefixes
and a distinct background; successful commands have no completion label. Hover
over a block to reveal **Copy output** in its lower-right corner. The block's
context menu also offers **Copy Command**. Text can be selected across blocks.
**Clear History** removes the displayed blocks without changing the input draft.

The inline code editor follows the latest output and scrolls with the history.
Its background stays plain until the code is submitted.
It supports multiline input (Shift+Enter), command
history, Ctrl+R history search, and Tab completion with argument assistance.
Press Ctrl+C with no text selected or choose **Cancel Execution** from the console
menu to interrupt the active command. Pasted code stays editable until you submit
it with Enter. When a script requests input, the prompt switches to **Input**,
and the response appears in that command's output block.
Tab opens code suggestions in a single panel with any argument hint above the
list. Up/Down select a suggestion without editing the draft; Enter or Tab inserts
it. Escape dismisses the panel without changing the input.
Click the current `>>>` or `...` prompt to open a larger code editor, or click
an executed block's `>>>` to reopen its source. The pointer changes to a pointing
hand over clickable prompts. The editor opens in a
non-modal window that stays on top, so the rest of the application stays usable.
**Copy Code** copies the source.
**Use in Console** returns the edited draft to the input editor, where Enter
submits it. Opening a past command or cancelling leaves the console draft
unchanged. **Edit Input...** in the context menu opens the same editor.

Profiles have a friendly name, an instance type (scripting provider), startup code,
and a remote-access option. **Edit Profiles...** saves profiles for future instances.
The startup code editor shows line numbers. Tab and
Shift-Tab indent and unindent the current line or selected lines; Enter preserves
leading whitespace. Ctrl-Tab and Ctrl-Shift-Tab move focus to the next or previous
control. Loading and pasting preserve the supplied text and indentation.
The console input popup uses the same editor. Editing startup code does not execute it.
Existing instances retain the profile they were created with; **+** duplicates
that profile even after its saved definition is edited or deleted. Selecting a
profile from the arrow menu uses its saved definition. Startup code runs once in
the new interpreter, using the window's execution context. Reopening a tab does
not rerun it. Providers must support block execution to use startup code.

**Python** starts a local interpreter with no additional startup code. **Remote
Python** imports `view_info`, `list_sections`, `search_functions`, `resolve_function`, `decompile_function`,
`function_callers`, and `function_callees` from `binaryninja.scriptinghelpers` into
the interpreter and enables remote access after startup succeeds. Failed startup
leaves the console available for inspection, with errors in its transcript, and
does not automatically register it for remote access. Closing the tab while
startup runs does not interrupt initialization.

A cloud icon appears before a console tab's name while its instance is registered
and the server is running. Click the icon to copy that instance's connection info,
including when another tab is selected.

The three-bar menu at the right of the console tabs contains **Copy Connection
Info**, **Enable/Disable Remote Access**, **Start/Stop Server**, execution context
selection, instance termination, and **Open Existing Instance**. Opening the menu
does not enable remote access. **Copy Connection Info** is available when the
selected instance is registered and the server is running. It provides the URL, bearer
token, instance ID, and a path to the bundled agent skill. This starts a local HTTP service; it does not move code or
data to a cloud host. Treat the token as access to code execution in Binary Ninja.

**Disable Remote Access** unregisters the selected instance without losing its
variables or stopping its code. **Stop Server** suspends access to all registered
instances and retains their registrations. **Terminate Instance** stops a session.
Closing a tab leaves its instance available in the three-bar menu's **Open Existing Instance**.
The session’s `state` is `open` while it accepts work, `terminating` while it
drains, and `closed` when stopped. Sessions last for the lifetime of the application.

Remote submissions appear in the same transcript with a `[remote]` label. One
execution runs per instance. Additional submissions return a busy error; input
for `input()` is submitted separately. Cancellation is best effort, particularly
while Python is inside a native call. A disconnected HTTP client does not cancel
execution.

## HTTP workflow

For agents, start with the [Binary Ninja skill](../files/SKILL.md)
(<a href="../files/SKILL.md.txt" download="SKILL.md">download SKILL.md</a>). The same
`SKILL.md` ships in `skills/binaryninja/` under the installation's resource
directory (inside `Contents/Resources` on macOS). Connection info supplies its
absolute path as `skill`, with an instruction to read it before connecting.
This makes the installed-version guidance available even before the HTTP client
has loopback access; it does not automatically install a skill in an agent's
configuration. If the local file is inaccessible, authenticated `GET /skill`
returns the same Markdown as JSON (`format` and `content`).

All requests require `Authorization: Bearer TOKEN`. POST and PUT requests use
`Content-Type: application/json`. The server binds to loopback and accepts ordinary
HTTP clients. Browser-origin requests are not supported.

Start with authenticated `GET /`. It returns the available endpoints, execution
workflow, and Python examples, including `openUiFile` and `inspectUiFile` for GUI
operations. `GET /help` returns this guide as JSON (`format` and `content`). Unknown
endpoints point back to discovery. The root and help require the same bearer token
as execution; no plugin installation or local source-code search is needed.

Use the copied instance ID to share the selected console's namespace. Create a new
instance only when you want a separate interpreter. If a sandbox blocks loopback
connections, grant your HTTP client local-network access through its normal
permission mechanism and retry the same URL and token. Sandboxed clients can report
a refused connection (including curl exit 7) even when the listener is running.
Check permissions before treating that result as a stopped listener. If an
authorized attempt is still refused, check the listener at the copied URL; copy
fresh connection info if it was restarted. A timeout alone does not establish
either a stopped listener or invalid credentials.

The [skill's connection check](../files/SKILL.md#check-the-connection) parses the
complete copied JSON and reports transport failures separately from HTTP errors.
It connects directly to loopback without ambient proxies or redirects.

Access failures return JSON with an `error` code and a recovery `message`:

| Status | Error | Recovery |
| --- | --- | --- |
| 400 | `invalid_host` | Use the copied URL without overriding Host; check proxy settings. Host must be `127.0.0.1:PORT` or `localhost:PORT` with the listener's port. |
| 403 | `unsupported_origin` | Use a non-browser HTTP client; requests containing Origin are rejected. |
| 401 | `missing_authorization` | Supply `Authorization: Bearer TOKEN`. |
| 401 | `invalid_token` | Verify the exact Bearer header and copied token for this listener. Tokens change when the listener restarts. |

Origin and Host checks precede credential validation. None of these errors echo
credentials. Every endpoint uses the same access checks, so retrying `/skill`
instead of `/` cannot fix an invalid token. Only request fresh connection info
after checking the supplied credentials or restarting the listener; repeatedly
copying an unchanged block does not help.

Use the copied URL and token with a standard HTTP client. For example:

```python
import json
from urllib.request import Request, urlopen

url = "http://127.0.0.1:PORT"  # Copy Connection Info
TOKEN = "COPIED_TOKEN"

def request(path, payload=None):
    req = Request(url + path,
                  data=None if payload is None else json.dumps(payload).encode(),
                  headers={"Authorization": f"Bearer {TOKEN}",
                           "Content-Type": "application/json"})
    with urlopen(req, timeout=40) as response:
        return json.load(response)

instance = 1  # Use the instance ID from Copy Connection Info.
execution = request(f'/instances/{instance}/executions', {
    'requestId': 'function-summary-1',
    'code': '''import json
if bv is None:
    raise RuntimeError('Select a BinaryView before inspecting functions')
candidates = [f for f in bv.functions if f.name.startswith('parse')]
print(json.dumps({'count': len(candidates), 'functions': [
    {'name': f.name, 'start': hex(f.start)} for f in candidates[:20]]}))'''
})
print(execution['output'])
print(execution['errors'])
# Short tasks normally finish in this request. Collect unfinished work later:
if execution['status'] == 'running' and not execution['waitingForInput']:
    execution = request(f"/instances/{instance}/executions/{execution['id']}"
                        f"?waitMs=25000&after={execution['cursor']}")
    print(execution['output'])
    print(execution['errors'])
```

Creating an instance over HTTP also registers it for remote access. Existing
instances must be registered from the console or the native scripting API before
HTTP clients can discover or access them. Registration preserves their namespaces,
context policy, and execution state.

### Execution results and bounded waiting

Submission waits up to `waitMs` milliseconds, default **1000**, maximum **25000**.
Use `waitMs: 0` for an immediate snapshot. Collection uses
`GET /instances/ID/executions/EXECUTION?waitMs=25000&after=CURSOR` with the same
default. Both return HTTP 200 for terminal executions and 202 for running ones,
with one response shape:

```json
{
  "id": 7,
  "status": "succeeded",
  "output": "42\n",
  "errors": "",
  "warnings": "",
  "cursor": 18,
  "truncated": false,
  "waitingForInput": false,
  "timedOut": false,
  "waitLimited": false
}
```

Output contains only this execution's retained text, excluding submitted source.
`errors` and `warnings` contain their respective streams; use `status` to determine
the execution outcome. Script exceptions return `failed` with error text, not an
HTTP transport error. `completed` is a legacy provider's unknown outcome.

A deadline returns `running` and `timedOut: true`; the script continues. `waitMs: 0`
is not a timeout. A script requesting input returns promptly with
`waitingForInput: true`. When the 16 waiting-request slots are occupied, additional
requests return a snapshot with `waitLimited: true` if still running and not
waiting for input. Collect again later; neither flag cancels or loses work.
Waiting uses asynchronous notifications without holding session/provider locks.
The server permits 32 connections; waits leave capacity for cancellation and input.
Each connection serves one request with a 45-second deadline, including a maximum
10-second body read and 25-second execution wait. Use a client timeout above the
requested wait, with room for transport overhead.

Pass the last returned `cursor` as `after` to collect only newer output. Cursors
come from the shared transcript, but result text and truncation are scoped to the
requested execution. `truncated: true` means some of its output newer than `after`
was evicted; record that gap. A completed execution's cursor remains stable.
`/instances/ID/events?after=CURSOR` returns shared transcript events
for progress and console use (`input`, `output`, `warning`, `error`, `completed`).
Its truncation flag applies to the shared transcript. Both event and execution
endpoints require each supplied cursor to be a single unsigned decimal integer.

The native session APIs expose the same nonblocking snapshot: Python
`session.execution_result(execution_id, after=0)`, C++ `GetExecutionResult`, and
Rust `execution_result_json`. Local submissions remain nonblocking, and local
result access does not require remote registration. Bounded waiting is an HTTP
operation so it cannot accidentally block the GUI thread.

A repeated `requestId` with identical source and mode retrieves the existing
execution, including its results; changing either is a conflict. Each session
retains its last 256 execution records and, independently, its last 256 distinct
request IDs. While a request ID is retained, retrying an evicted execution returns
HTTP 410 `expired_request` instead of rerunning it. Once the request ID itself has
been evicted, deduplication is no longer guaranteed. Use a unique ID for each
intended execution and never automatically retry an expired or older request.
Retrieving an evicted execution returns HTTP 410 `expired_execution`; an unknown
ID returns HTTP 404 `unknown_execution`.

Disabling remote access wakes pending waits with HTTP 404 and preserves accepted
work. Stopping the listener disconnects clients but does not stop their executions.
Restart it, copy fresh connection information, and collect the original execution.

Supply program input with `POST /instances/ID/executions/EXECUTION/input` and
`{"input": "text\n"}`. Request cancellation with the corresponding `/cancel`
endpoint and `{}`. Locally, call `session.cancel(execution_id)` on a Python
`ScriptingSession`. It returns `True` when the request is accepted. Check
`session.execution_result(execution_id)` for the final status. To request
termination of the entire instance, use `DELETE /instances/ID`. Running code
can continue until the provider processes the request.

## Python analysis helpers

`from binaryninja import scriptinghelpers as helpers` provides a small set of
analysis conveniences in local consoles, remote instances, and headless scripts.
Enabling remote access itself does not inject helper functions into the namespace.
The **Remote Python** profile explicitly imports them through its editable startup code.

- `view_info(view)` returns loaded-view identity, architecture/platform, address
  span, raw-data length, analysis state, and function/section counts. It neither
  loads a file nor waits for analysis. Views without a default architecture or
  platform return null for those fields. Raw-data length is not database file size.
- `list_sections(view, offset=0, limit=100)` returns a page of section names,
  end-exclusive address ranges, lengths, and semantics, ordered by address and name.
- `search_functions(view, query="", offset=0, limit=100)` searches short, full,
  and raw names and returns a page of function identities with `total_bytes` and
  `basic_block_count`. Byte counts sum basic-block lengths, including overlaps;
  they do not describe a contiguous address span or size on disk.
- `resolve_function(view, name_or_address, arch=None, platform=None)` returns a
  native Function, rejecting missing or ambiguous matches.
- `decompile_function(function, offset=0, limit=12000)` waits for analysis and
  returns Pseudo C with its function identity and signature. Run this on the
  scripting thread or a separate Python thread, not the UI or a core worker thread.
- `function_callers(function, offset=0, limit=100)` and
  `function_callees(function, offset=0, limit=100)` retain call-site addresses;
  unresolved outgoing sites have a null target.

Paged results are JSON-serializable dictionaries with `offset`, `total`, and
`next_offset`. List pages use `items` and count records (maximum limit 1000);
decompilation pages use `text` and count Unicode characters (maximum limit 64000).
Pass `next_offset` back as `offset` until it is null. Pages reflect current
analysis, so keep the view stable while collecting them. Search and reference
helpers do not wait for background analysis.

For full, unbounded text through the ordinary API, `str(function.pseudo_c)` now
renders Pseudo C; `.lines` returns its individual lines with addresses. Check
that the representation is available before using it.

For native collection access, `view.sections` maps names to Section objects;
iterate `.values()` for objects. Function byte counts use `function.total_bytes`.
An exception during inspection leaves earlier assignments in the interpreter:
reuse the loaded view and correct the failed inspection instead of loading again.

## Independent workers

Create a named instance with `POST /instances`, bind its intended context, and
submit with `waitMs: 0`. Continue independent work through another instance, then
collect the worker's result with a bounded GET. Keep large intermediate values in
the worker's namespace and print a compact summary:

```python
candidates = [f for f in bv.functions if f.name.startswith('parse')]
print({'count': len(candidates), 'first': [f.name for f in candidates[:5]]})
```

A later execution in that same instance can inspect `candidates[0]` without
recomputing the list. Workers remain visible through the console's existing
instance picker. Reuse them or explicitly delete them when finished. Closing a tab
or disconnecting is not cancellation. Namespaces are independent, but BinaryViews
can be shared: coordinate edits. Multiple instances are neither a sandbox nor a
guarantee of parallel Python speedups.

## Context and analysis

Console-created instances follow their window's current selection. Enabling remote
access preserves that policy. HTTP-created sessions capture the active window’s GUI
context at creation. The terminal context menu offers **Execution Context** choices
for pinning a selection or following a window. Inspect `/contexts` and use `PUT /instances/ID/context` with
`{"context": ID, "follow": false}` to pin a context, or `follow: true` to follow it.
Context changes require an idle session. Headless code can open and retain its own
BinaryViews using `binaryninja.load`.

An execution uses a context snapshot. Closing a file releases managed context
references; variables deliberately retained by a script may keep a view alive.
Interpreter completion does not imply background analysis has completed. Use
`bv.update_analysis_and_wait()` when subsequent code needs finalized analysis.
Group edits using the existing undo APIs, for example `with bv.undoable_transaction():`.

Return only useful results: keep BinaryViews, functions, and helper functions in
the interpreter, and print filtered text or JSON. The HTTP layer does not serialize
arbitrary Binary Ninja objects or provide a separate analysis-tool catalog.

## Opening files in the UI

Submit the `python.openUiFile` source returned by `GET /`, replacing its `path`
with the desired absolute path (use a JSON or Python string serializer when
constructing source). It uses `binaryninjaui.UIContext.activeContext().openFilename`
inside `binaryninja.execute_on_main_thread_and_wait`. It validates the path first,
checks the open result, and prints the active view's filename. Exceptions from the
main-thread callback are carried back to the executing script so failures appear
in execution status and transcript errors.

Collect the execution to completion and read its output; compare the returned
filename with the requested file. `python.inspectUiFile` independently reads the
active UI view on the main thread. File format or load-options dialogs may require
user input before opening finishes. Do not interpret submission acceptance as
proof that a file opened.

These examples use the focused GUI window, or the sole open window when Binary
Ninja has no focused widget. If several windows are open without focus, they report
the window titles so the script can explicitly select a `UIContext` from
`UIContext.allContexts()`. They require the GUI application;
`binaryninjaui` is unavailable in the headless launcher. `binaryninja.load(path)`
opens a view for scripted analysis and does not create a UI tab. After opening a
UI file, the current execution still has its original context snapshot. Use a new
execution in a following console, or inspect `/contexts` and bind the desired
context before analyzing the new view. Keep analysis waits off the GUI thread.

## Headless server

The `binaryninja_scripting` launcher hosts the same Rust core service without Qt.
Use `--port PORT` to choose a port (the default `0` selects an available port), and
`-p` to disable user plugins. It prints connection information to stdout on startup.
The standalone launcher retains the previous headless server's edition/platform
availability: Commercial, Headless, and Ultimate builds on macOS and Linux.
The GUI service is available in GUI builds on all supported platforms.

## Provider capabilities and limits

`/providers` enumerates provider names. Capabilities are instance-specific and are
reported in each instance's `capabilities` object: `blockExecution`, `cancellation`,
and `programInput`. A null capability means a legacy provider has not declared it.
Legacy completion reports `completed` with an unknown outcome; extended providers
report `succeeded`, `failed`, or `cancelled` explicitly. Block execution is rejected
when unsupported. Existing interactive providers remain usable with
`{"mode": "interactive", "code": "..."}`.

The service permits 128 sessions, 32 concurrent connections, 1 MiB source blocks,
256 retained execution records and 256 request IDs per session, and 4 MiB / 4096 retained transcript
events per session. Request IDs are at most 256 bytes. Tokens rotate on listener
restart; copy connection information again after restarting the server.
