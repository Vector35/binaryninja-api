---
name: binaryninja
description: Analyze binaries and operate Binary Ninja through a supplied remote scripting connection, using its persistent Python interpreter and installed APIs.
---

# Binary Ninja remote scripting

Use the URL, token, and instance from the supplied connection info. Scripts run
inside Binary Ninja and share the selected console's interpreter. Keep analysis
objects there; return compact text or JSON to the client.

## Connect and execute

- Use an ordinary HTTP client with `Authorization: Bearer <token>` on every
  request and `Content-Type: application/json` on POST and PUT. Keep the token
  out of reports and saved scripts.
- Authenticated `GET /` describes the endpoints and supplies executable Python
  UI recipes. `GET /help` returns the protocol guide as JSON with Markdown in
  `content`; `GET /skill` returns this skill in the same format.
- Reuse the supplied instance. If none was supplied, `GET /instances` lists
  registered instances. Create one with `POST /instances` and
  `{"provider": "Python", "name": "Analysis"}` only when a separate interpreter
  is needed. Inspect the selected instance's capabilities for other providers.

### Check the connection

Start with this read-only check. Replace the placeholder with the **entire copied
connection JSON**, without retyping its token. Run it through the client's normal
command tool; keep credentials out of saved scripts and reports. This uses a
direct loopback connection without ambient HTTP proxies or redirects. It still
requires sandbox permission to reach loopback.

```sh
python3 - <<'PY'
import errno
import http.client
import json
import re
from urllib.parse import urlsplit

try:
    info = json.loads(r'''PASTE CONNECTION JSON HERE''')
    url = urlsplit(info['url'])
    token = info['token']
    if (url.scheme != 'http' or url.hostname not in ('127.0.0.1', 'localhost')
            or not url.port or url.username or url.password
            or url.path not in ('', '/') or url.query or url.fragment
            or not re.fullmatch(r'[0-9a-f]{64}', token)):
        raise ValueError()
except (ValueError, KeyError, TypeError, AttributeError):
    raise SystemExit('invalid_connection_info: use the complete copied JSON')

connection = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
try:
    connection.request('GET', '/', headers={'Authorization': 'Bearer ' + token})
    response = connection.getresponse()
    data = json.load(response)
    if not isinstance(data, dict) or (response.status == 200
            and data.get('service') != 'Binary Ninja Remote Scripting'):
        raise ValueError()
    print(json.dumps({'status': response.status,
                      **{k: data[k] for k in ('service', 'error', 'message') if k in data}}))
    raise SystemExit(0 if response.status == 200 else 1)
except TimeoutError:
    raise SystemExit('connection_timeout: no timely response; check listener and permissions')
except OSError as error:
    reason = {errno.EPERM: 'permission_denied', errno.EACCES: 'permission_denied',
              errno.ECONNREFUSED: 'connection_refused'}.get(error.errno, 'connection_failed')
    raise SystemExit(f'{reason}: errno={error.errno}; follow the recovery table')
except (http.client.HTTPException, ValueError):
    raise SystemExit('invalid_response: expected Binary Ninja discovery JSON')
finally:
    connection.close()
PY
```

| Result | Recovery |
| --- | --- |
| `permission_denied`, or a sandbox tool denies loopback access | Request loopback access through the client's normal permission mechanism, then retry the **same URL and token**. Changing HTTP libraries does not grant access. |
| `connection_refused` or curl exit 7 | A sandbox can make a live listener look unreachable. Check permissions first. If an authorized attempt is still refused, check whether the listener is running at the copied URL. Copy fresh info if it was restarted. |
| `connection_timeout` | Check listener responsiveness and permissions; a timeout does not establish that the token expired or the listener stopped. |
| HTTP 401 `missing_authorization` | Send `Authorization: Bearer <token>` on every request. |
| HTTP 401 `invalid_token` | Verify the exact copied token and Bearer header against this listener. Get fresh info if the listener restarted or the supplied credentials still fail after that check. |
| HTTP 400 `invalid_host` | Use the copied URL without overriding Host; check proxy settings. |
| HTTP 403 `unsupported_origin` | Use a supported non-browser HTTP client. Browser-origin requests are rejected. |

HTTP errors mean a server was reached; permission and connection failures happen
before an HTTP response. `/`, `/help`, `/skill`, and execution routes use the same
authentication. Switching endpoints cannot fix an invalid token. Do not repeatedly
ask for an unchanged connection block or restart Binary Ninja to resolve a sandbox
denial. Report the observed error and permission state if recovery remains blocked.

### Execute and collect

Submit Python with `POST /instances/ID/executions`:

```json
{"code": "print('Connected to Binary Ninja')", "requestId": "unique-task-id", "waitMs": 1000}
```

Inspect `status`, `output`, `errors`, and `warnings` in the response. HTTP success
does not mean the script succeeded. For `running`, collect with
`GET /instances/ID/executions/EXECUTION?waitMs=25000&after=CURSOR`, using the last
returned cursor. Set the client timeout above the requested wait. `timedOut` and
`waitLimited` mean execution continues, not that it should be resubmitted.

`succeeded`, `failed`, `cancelled`, and `incomplete` are terminal. `completed`
means a legacy provider did not report an outcome; inspect its errors.
To interrupt a running execution, send `POST /instances/ID/executions/EXECUTION/cancel`
with `{}`, then collect its final status using the same execution ID.
`waitingForInput` requires input through the execution's `/input` endpoint.
`truncated` means retained output was lost. HTTP 410 means the execution or retry
record expired; do not automatically rerun it. A recent retry with the same
`requestId` and identical code retrieves the existing execution, but this
deduplication window is bounded.

## Choose the view and preserve state

Python imports and ordinary variables persist between executions. **`bv`,
`current_function`, `current_address`, and other console context variables are
managed by Binary Ninja and refreshed for each execution.** Do not assign a
loaded file to `bv`; use an ordinary variable such as `view`.

For a task on the current file, check `bv` and its identity before using it:

```python
if bv is None:
    raise RuntimeError('No BinaryView in this execution context')
view = bv
print({'filename': view.file.original_filename, 'viewType': view.view_type})
```

For a request to open a file in Binary Ninja's UI, use the `python.openUiFile`
recipe from `GET /`. It calls `UIContext.openFilename` through
`binaryninja.execute_on_main_thread_and_wait`, selects the focused or sole window,
and reports the opened filename. Verify that filename. If multiple unfocused
windows exist, select the intended window explicitly. Python API operations
should not require screen automation.

An execution retains its original context snapshot even after opening a UI tab.
Before analyzing the new file, use `GET /contexts` and
`PUT /instances/ID/context` with `{"context": ID, "follow": false}` to select it
for the next execution. `follow: true` follows that window's selection. Context
changes require an idle instance. A saved `view` variable still refers to the
previous view until explicitly replaced.

For headless analysis, run the load step once, separately from inspection, and
retain the result:

```python
import binaryninja as bn
view = bn.load('/absolute/path/to/binary')
if view is None:
    raise RuntimeError('Could not load the binary')
print({'filename': view.file.original_filename, 'viewType': view.view_type})
```

`bn.load` does not open a UI tab. Resolve an application bundle to its executable
before loading. Reuse a previously loaded view instead of repeatedly analyzing
the same file. Run UI operations on the main thread, but keep analysis and
`view.update_analysis_and_wait()` on the scripting thread. Script completion and
background analysis completion are separate.

If an inspection raises an exception, assignments that already completed remain
in the interpreter. A failure reading a section or function property does not
discard `view`. Inspect the failing object's type and property documentation,
then submit only the corrected inspection with a new request ID. Do not rerun
`bn.load` or overwrite `view` to recover from an `AttributeError`. Check
`helpers.view_info(view)` if its identity is uncertain.

## Discover APIs and inspect functions

Import the analysis helpers explicitly; they work in local consoles, remote
instances, and headless scripts. The default Remote Python console profile also
imports the individual helpers through its startup code; other profiles may not:

```python
from binaryninja import scriptinghelpers as helpers
```

| Helper | Result |
| --- | --- |
| `helpers.view_info(view)` | Loaded-view identity, architecture/platform, address span, raw-data length, analysis state, and function/section counts; no reload or analysis wait. |
| `helpers.list_sections(view, offset=0, limit=100)` | Section names, address ranges, byte lengths, and semantics, ordered by address and name. |
| `helpers.search_functions(view, query, offset=0, limit=100)` | Case-insensitive name search; an empty query lists functions. Results include short/full/raw names, `total_bytes`, and `basic_block_count`. |
| `helpers.resolve_function(view, name_or_address, arch=None, platform=None)` | Native `Function` for an exact name or start address; raises on missing or ambiguous matches. Addresses can be integers or `0x` strings. |
| `helpers.decompile_function(f, offset=0, limit=12000)` | Pseudo C text with function identity, signature, and pagination; waits for the function's analysis. |
| `helpers.function_callers(f, offset=0, limit=100)` | Known incoming calls, including source functions and call-site addresses. |
| `helpers.function_callees(f, offset=0, limit=100)` | Possible outgoing calls with call-site and target addresses; `target: null` explicitly marks an unresolved site. |

Paged helpers return JSON-serializable dictionaries with `offset`, `total`, and
`next_offset` (null on the last page). Search and reference pages contain `items`;
decompilation pages contain `text`. List offsets count items and limits are capped
at 1000; decompilation offsets count Unicode characters and limits are capped at
64000. Pass `next_offset` as the next `offset` to continue without losing the rest
of a long line. Keep analysis/settings stable while paging, or retain a rendered
result in the interpreter. Search and reference helpers do not wait for analysis.

Start a binary overview from the retained view:

```python
from binaryninja import scriptinghelpers as helpers
import json
print(json.dumps({
    'binary': helpers.view_info(view),
    'sections': helpers.list_sections(view, limit=40),
    'functions': helpers.search_functions(view, limit=40),
}))
```

For direct API use, `view.sections` is a mapping: iterate
`view.sections.values()` for Section objects or `.items()` for name/object pairs.
`Function.total_bytes` sums basic-block lengths, including overlaps; it is not a
contiguous address span or an on-disk size. There is no `Function.total_size`.
Use symbol enums such as `bn.SymbolType.ImportedFunctionSymbol`,
`ImportedDataSymbol`, and `ImportAddressSymbol` when selecting imports; avoid
matching the text of an enum. Read string values only for the selected page.

Use installed Python APIs instead of raw core functions. For an unfamiliar API,
inspect a specific object's signature and docstring with `inspect.signature`
and `inspect.getdoc`. Filter `dir(type(view))` by relevant terms when the method
name is unknown. Bound these results rather than dumping an entire module's
help. Do not guess methods such as `BinaryViewType.get_view_of_file`; use
`bn.load` for loading.

Resolve functions before rendering them. Search for a name fragment such as
`main` or `Dog` instead of guessing mangled names. Start with `helpers.search_functions`
and select an exact name or address with `helpers.resolve_function`. This avoids
silently choosing between implementations, imported stubs, or platform variants.
Use `view.get_functions_containing(address)` for an interior address. If `main` is absent, inspect
`view.entry_point` and startup callees; distinguish the entry point from a
recovered application main function.

For decompiled text, use Pseudo C. For IL-specific analysis, use the requested
`f.hlil`, `f.mlil`, or `f.llil`. Generate advanced analysis only for the functions
needed. For a selected function `f`, batch decompilation and call-site inspection:

```python
import json
print(json.dumps({
    'decompilation': helpers.decompile_function(f),
    'callees': helpers.function_callees(f, limit=20),
}))
```

For direct API use, `str(f.pseudo_c)` renders the full function body and
`f.pseudo_c.lines` exposes individual lines with addresses. Check that `pseudo_c`
is not None and bound text before printing. State when an excerpt is incomplete.
Do not present loading placeholders or unavailable IL as completed decompilation.
Follow relevant callees and references before explaining behavior that is not
evident in the selected function. Resolve indirect calls from evidence such as
vtable entries; possible targets from analysis are not proof of runtime dispatch.

## Keep work bounded and changes reviewable

Batch related filtering and inspection in the interpreter. Retain candidate
lists and intermediate objects; print counts, selected names and addresses, and
bounded excerpts. Avoid dumping all functions, strings, or IL. Bound both item
counts and text length before printing; transcript retention is not a response
size budget.

On the client, parse the complete HTTP response and check execution status and
errors. Bound values inside the submitted script or use helper pagination;
slicing serialized response JSON can hide errors and produce invalid JSON.

For requested edits, use `with view.undoable_transaction():` around related
changes where supported, then inspect the affected names, types, or comments.
Saving a database is a separate operation from changing its in-memory view.

One execution runs per instance. For independent work, create a named instance,
bind its context, submit with `waitMs: 0`, and collect its result later. Separate
interpreters can share BinaryViews; coordinate modifications. Disconnecting or
closing a console tab does not cancel work. Cancellation is best effort, and
terminating an instance discards its namespace.
