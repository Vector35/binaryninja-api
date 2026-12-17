# MCP Server

Binary Ninja can expose analysis data to MCP clients through the Model Context Protocol (MCP). This allows an AI assistant or other MCP client to inspect open files, open binaries, run analysis updates, and query read-only BinaryView information such as functions, symbols, strings, sections, disassembly, IL, and decompiled text.

Binary Ninja provides two MCP server variants:

| Variant | Binary | Transport | Availability |
| --- | --- | --- | --- |
| GUI MCP server | `binaryninja` | HTTP only | Runs inside the Binary Ninja GUI. Included with every GUI edition and supported on native Windows. |
| Headless MCP server | `binaryninja_mcp` | stdio only | Runs as a standalone command-line server. Included with Binary Ninja Commercial or Ultimate on macOS and Linux. Native Windows packages do not yet include `binaryninja_mcp.exe`. |

## Tool Overview

The exact tool list may change as the MCP server develops, but both server variants expose tools in the following broad categories:

- **File and view management**: list and open binaries, databases, and projects; select a view type when opening a binary; save or close an open binary.
- **Analysis control**: inspect analysis status, start an analysis update, run analysis and wait for completion, or abort active analysis work.
- **Binary overview**: request a compact triage summary of a BinaryView, including entry point, segment, section, symbol, function, string, and data variable counts.
- **Program structure**: list entry points, segments, sections, symbols, imports, exports, relocations, data variables, and strings.
- **Memory inspection**: read bytes from a BinaryView and receive the result as hex and base64.
- **Function inspection**: list and search functions, request function metadata, render disassembly, render decompiled Pseudo C, render IL, inspect basic blocks, callers, callees, cross-references, stack layout, and complexity metrics.
- **Analysis edits**: create and delete functions; create bookmarks; list, create, modify, and delete tags; and edit comments, symbols, and function prototypes.

Use your MCP client's tool listing UI or command to see the complete set of tools available in your installed Binary Ninja version.

Plugins can add their own tools, which both server variants offer alongside the built-in ones. See [Writing MCP Tools](../dev/mcp-tools.md).

### Creating Functions, Bookmarks, and Tags

Pass a `binary` handle from `bn_binary_list` or `bn_binary_open`. Function and bookmark creation require an `address` expression. Tag creation can take an `address` or target an entire `function`.

| Tool | Additional arguments and behavior |
| --- | --- |
| `bn_function_create` | Optional `platform` (defaults to the binary's platform). Creates a user function at a mapped address without changing the bytes. If a function already starts there on that platform, leaves it unchanged. |
| `bn_bookmark_create` | Required non-blank `text` label. Creates a bookmark in the UI's Tags panel without assigning a numbered hotkey. The label must not start with an integer (use `Review 1`, not `1 Review`). |
| `bn_tag_create` | Required `type` (the user tag category name); optional `text` and `icon`. Creates the category if the name is unused and uses `icon` only when creating it. An identical user tag at the same location is left unchanged. |

Bookmarks and tags attach to an address within a function, using the architecture of the block at that address. If no analyzed block contains the address and you omit `function`, they attach to data. If you just opened a binary, use `bn_analysis_update_and_wait` before annotating code so placement can use the completed analysis.

For example, call `bn_bookmark_create` with:

```json
{"binary": "<handle>", "address": "0x401020", "text": "Review initialization"}
```

If an address-based bookmark or tag call returns `ambiguous_function`, choose a location from `details.candidates` and retry with its `function` start address and any selectors needed. `arch` is the function's entry architecture; `addressArch` selects the block architecture when one function has blocks of different architectures at the target address. For example, to choose between functions with the same start and entry architecture on different platforms:

```json
{"binary": "<handle>", "address": "0x401020", "text": "Review initialization", "function": "0x401000", "platform": "linux-x86_64"}
```

To persist these edits headlessly, open an existing `.bndb` before editing and call `bn_binary_save` afterward. If you started from a raw binary, use the GUI to create the analysis database; the headless server cannot choose a Save As destination and can return `requires_user_choice`.

### Listing Tags and Editing Existing Analysis

| Tool | Additional arguments and behavior |
| --- | --- |
| `bn_tag_list` | Lists tag attachments and their IDs, including whole-function, code-address, and data tags. Use `address` or `type` to filter by exact match, or `userOnly: true` to exclude automatic references, notifications, and bookmarks. Use `offset` and `limit` to page through results. |
| `bn_tag_modify` | Pass `tagId` from `bn_tag_list` or `bn_tag_create`, and replacement `text`. An empty string clears the text. The category and locations stay unchanged; all locations sharing that ID show the new text. |
| `bn_tag_delete` | Pass `tagId`. Removes the tag from all its locations without deleting its category. |
| `bn_bookmark_modify`, `bn_bookmark_delete` | Pass the `tagId` returned by `bn_bookmark_create` or listed by `bn_tag_list` with `type: "Bookmarks"`. The list includes numbered slots, but neither tool can change them. Modifying requires a non-blank `text` label that does not start with an integer. |
| `bn_tag_type_list`, `bn_tag_type_create`, `bn_tag_type_modify`, `bn_tag_type_delete` | Manage user tag categories. Listing includes empty categories. Modify by `tagTypeId` and supply any of `name`, `icon`, and `visible`. Deleting a nonempty category requires `removeTags: true`. Categories containing automatic references cannot be deleted. Bookmark and notification categories are protected. |
| `bn_function_delete` | Pass `function` as an exact function start. Use `arch` and `platform` to disambiguate overlapping functions. Removes the analysis function and prevents automatic rediscovery without changing bytes or symbols. Entry points are protected. |

To tag a whole function, call `bn_tag_create` with `function` and `type` but no `address`. Tag modification and deletion are limited to user tags without automatic references.

`bn_comment_list` discovers view-level, whole-function, and instruction comments. For `bn_comment_get`, `bn_comment_set`, and `bn_comment_delete`, pass `comment` alone for a view-level address comment, `function` alone for a whole-function comment, or both for an instruction comment within that function. Use `arch` and `platform` when more than one function starts at the same address.

Use the list's `address` column as the `comment` input for `view` and `instruction` rows. For a `function` row, pass only the function selector, not `comment`. Nonempty instruction comments require an analyzed block of the selected function at that address. If the address no longer belongs to the function, you can still read or delete an existing comment.

### Components and Memory Mappings

- `bn_component_list`, `bn_component_create`, `bn_component_modify`, and `bn_component_delete` manage the component tree. Use the component IDs from the list to rename or move components; the root cannot be modified or deleted. Set `recursive: true` to delete a subtree. Deleting a component does not delete the underlying functions or data variables.
- `bn_component_member_list`, `bn_component_member_add`, and `bn_component_member_remove` manage direct membership. Add or remove one existing `function` or `datavar` at a time.
- `bn_segment_create`, `bn_segment_modify`, and `bn_segment_delete` manage user segments. Use `bn_segment_list` with `userOnly: true` to find identifiable user mappings. Pass the exact start as `segment` to modify or delete one. After moving a segment, use the new `segment` value returned by the edit. Raw views do not support user segments. Creation and modification validate the virtual range, backing data, and flags. They reject new overlaps rather than replacing another mapping; automatic segments are not editable.

The public memory map can split one segment into several regions. The user-only list combines a backed region with its zero-fill tail and skips ambiguous overlays. Fully unbacked regions lack ownership information, so the list includes only those created through MCP in the current session. If you know the exact start of an existing unbacked user segment, you can still modify or delete it.

Edits are undoable in Binary Ninja. The MCP tools do not expose undo history or execute undo or redo.

## Tool Calling Conventions

The MCP server exposes Binary Ninja state through a small set of identifiers and conventions. These are worth understanding because they differ from many REST APIs.

### Handles

Pass a `binary` handle to tools that read or edit a binary. Get the handle from the `binary` column of `bn_binary_list` or from `binary.handle` in the result of `bn_binary_open` or `bn_project_file_open`. The handle identifies a specific BinaryView; selecting a different view in the GUI does not change which view a tool call targets. To open a different view of a file, pass `viewType` to the open tool.

Project tools that take `project` use a separate handle from `bn_project_list` or `bn_project_open`. Treat both kinds of handles as opaque and session-scoped; do not construct them yourself.

### Address Expressions

Address parameters are strings, not JSON numbers. They are parsed as Binary Ninja expressions in the BinaryView identified by `binary`, so clients can use plain addresses, symbols, and expressions supported by Binary Ninja.

Binary-view-domain numeric parameters, such as byte counts for memory reads and ranges, accept either JSON integers or strings when the tool input schema advertises them. JSON integers are consumed directly. String values are parsed as Binary Ninja expressions in the selected BinaryView. Use `0n` for decimal strings when needed, for example `0n64`.

Examples:

```json
{"binary": "<handle>", "address": "0x401000", "length": 64}
```

```json
{"binary": "<handle>", "function": "main"}
```

```json
{"binary": "<handle>", "start": ".text", "length": "0n256"}
```

Use address expressions for fields named `address`, `start`, `end`, `function`, `symbol`, `comment`, `datavar`, and the `segment` edit selector. Use JSON integers or expression strings for byte-span input parameters such as `length` when the tool input schema advertises them. A `length` output column is returned metadata and does not imply that the tool accepts a `length` input. Metadata parameters such as pagination `offset` and `limit`, symbol `ordinal`, and collection caps such as `maxItems` are JSON integers only.

Function tools identify a function by its start address expression:

```json
{"binary": "<handle>", "function": "0x401000"}
```

If functions at the same start address have different entry architectures, use `arch` to choose between them:

```json
{"binary": "<handle>", "function": "0x401000", "arch": "x86_64"}
```

If they also share an entry architecture, use `platform` where the tool schema supports it. For example, bookmark and tag creation can select a platform as shown in [Creating Functions, Bookmarks, and Tags](#creating-functions-bookmarks-and-tags).

### Ranges, Queries, and Pagination

List tools accept range filters only when their input schema advertises these fields:

- `address`: exact address match
- `start` plus `length`: byte range
- `start` plus `end`: byte range with exclusive end address

Use either `address` or `start`, not both. Use either `length` or `end`, not both.

`query` fields are case-insensitive substring filters, not regular expressions.

Entry point, segment, and section list tools do not take address-range filters. `bn_segment_list` additionally accepts `userOnly` to select source user mappings instead of resolved segments.

Large lists are paginated with `offset` and `limit`. Responses include `count`, `total`, `nextOffset`, and `truncated`; if `truncated` is true, call the same tool again with `offset` set to `nextOffset`. A page also ends early once its rows reach about 32 KB. The response then sets `truncatedBy` to `"bytes"`.

Addresses in tool output are formatted as hexadecimal strings so clients do not lose precision when handling 64-bit addresses.

## GUI Server

The GUI MCP server is hosted inside the Binary Ninja application. It uses HTTP only and must be both enabled and started before a client can connect. Some MCP clients refer to this as an HTTP or streamable HTTP server.

On Windows, use this built-in HTTP server for native MCP clients. Binary Ninja does not yet ship a standalone `binaryninja_mcp.exe` in Windows packages.

### Enable and Start

1. Open Settings with `[CMD/CTRL] ,`.
2. Enable `ui.mcp.enabled`. This setting requires a restart.
3. Optionally configure the HTTP settings:
    - `ui.mcp.port`: HTTP port. Default: `24642`; use `0` for an OS-assigned port
    - `ui.mcp.endpoint`: HTTP endpoint path. Default: `/mcp`
    - `ui.mcp.token`: Optional bearer token. Leave blank to disable HTTP authorization
4. Restart Binary Ninja.
5. Start the server with `Plugins > MCP > Start Server`.
6. Use `Plugins > MCP > Copy Connection Info` to copy the exact URL and authorization header for your current session.

Use `Plugins > MCP > Stop Server` to stop the server.

### GUI Commands

The GUI server adds these commands under `Plugins > MCP`. They are also registered as UI commands, so they can be found by name from command search or key binding configuration:

- `MCP\Start Server`: Start the GUI MCP HTTP server. This command is available when the server is not already running.
- `MCP\Stop Server`: Stop the GUI MCP HTTP server. This command is available while the server is running.
- `MCP\Copy Connection Info`: Copy the current connection details to the clipboard and write them to the log. When the server is running, the copied text includes the URL and, if configured, the `Authorization` header. When the server is not running, the copied text reports that the server is not running.

With default settings, the GUI MCP server listens at:

```text
http://127.0.0.1:24642/mcp
```

If `ui.mcp.token` is set, configure your MCP client to send:

```text
Authorization: Bearer <token>
```

If `ui.mcp.port` is `0`, the operating system chooses a port when the server starts. Use `Plugins > MCP > Copy Connection Info` instead of guessing the URL.

## Headless Server

The standalone `binaryninja_mcp` server is for headless operation and uses stdio only. Configure your MCP client to launch `binaryninja_mcp` as a local command-line MCP server.

The headless server opens and analyzes files without the GUI and exposes the same built-in BinaryView inspection and editing tools as the GUI server. Some file operations that require a GUI choice are not available headlessly.

Native Windows packages do not yet include `binaryninja_mcp.exe`. On Windows, connect to the built-in GUI MCP HTTP server instead. If you require the headless stdio server, install and run the Linux build of Binary Ninja under WSL and use the Linux `binaryninja_mcp` executable from that environment.

Use the full path to `binaryninja_mcp` in client configuration unless it is already on your `PATH`.

By default, `binaryninja_mcp` loads plugins the same way as the main Binary Ninja executable. Launch it with `-p`, or set `BN_DISABLE_USER_PLUGINS`, to disable user and Extension Manager plugins for that server process.

!!! warning "Headless Server Availability"
    The `binaryninja_mcp` headless server is not available in Binary Ninja Free or Personal and is not yet available in native Windows packages. The headless stdio examples below require an edition and platform that include the headless server, or a Linux installation running under WSL.

## Client Configuration Examples

MCP client configuration formats change over time. Use these examples as starting points, and check each client's own documentation for the latest supported fields.

On native Windows, use the GUI HTTP examples below. The headless stdio examples apply to macOS, Linux, or a Linux Binary Ninja installation running under WSL.

### Claude Desktop

Claude Desktop can launch the headless stdio server from its MCP server configuration. See the [MCP local server guide](https://modelcontextprotocol.io/docs/develop/connect-local-servers) for current Claude Desktop setup details.

```json
{
  "mcpServers": {
    "binaryninja": {
      "command": "/path/to/binaryninja_mcp"
    }
  }
}
```

### Cursor

Cursor supports both stdio and HTTP MCP servers in `mcp.json`. See the [Cursor MCP documentation](https://cursor.com/docs/mcp.md) for current configuration locations and fields.

Headless stdio:

```json
{
  "mcpServers": {
    "binaryninja-headless": {
      "type": "stdio",
      "command": "/path/to/binaryninja_mcp"
    }
  }
}
```

GUI streamable HTTP:

```json
{
  "mcpServers": {
    "binaryninja-gui": {
      "url": "http://127.0.0.1:24642/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

Omit `headers` if HTTP authorization is disabled.

### VS Code

VS Code supports MCP servers in workspace `.vscode/mcp.json` files and user profile configuration. See the [VS Code MCP server documentation](https://code.visualstudio.com/docs/agent-customization/mcp-servers) for current setup details.

Headless stdio:

```json
{
  "servers": {
    "binaryninja-headless": {
      "command": "/path/to/binaryninja_mcp"
    }
  }
}
```

GUI HTTP:

```json
{
  "servers": {
    "binaryninja-gui": {
      "type": "http",
      "url": "http://127.0.0.1:24642/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

Omit `headers` if HTTP authorization is disabled.

### Codex

Codex stores MCP configuration in `~/.codex/config.toml` or project-scoped `.codex/config.toml` files. See the [Codex MCP documentation](https://developers.openai.com/codex/mcp) for current CLI and config-file options.

Headless stdio:

```toml
[mcp_servers.binaryninja_headless]
command = "/path/to/binaryninja_mcp"
```

GUI HTTP:

```toml
[mcp_servers.binaryninja_gui]
url = "http://127.0.0.1:24642/mcp"
bearer_token_env_var = "BN_MCP_TOKEN"
```

Set `BN_MCP_TOKEN` to the value of `ui.mcp.token`. Omit `bearer_token_env_var` if HTTP authorization is disabled.

## Troubleshooting

If an MCP client cannot connect to the GUI server:

- Confirm `ui.mcp.enabled` is enabled.
- Confirm the server has been started with `Plugins > MCP > Start Server`.
- Use `Plugins > MCP > Copy Connection Info` and copy the exact URL and token header into the client configuration.
- If you changed `ui.mcp.port` or `ui.mcp.endpoint`, restart the GUI MCP server.
- Check the Binary Ninja log for MCP startup errors.

If a headless client cannot start `binaryninja_mcp`:

- On native Windows, use the GUI HTTP server or run the Linux headless server under WSL; `binaryninja_mcp.exe` is not yet shipped.
- Use an absolute path to `binaryninja_mcp`.
- Confirm the installed product includes the headless MCP server.
- Run the same command manually in a terminal to check for startup errors.
