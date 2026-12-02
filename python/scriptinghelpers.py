"""Bounded analysis summaries for local, remote, and headless Python scripts.

Import this module explicitly; enabling remote access does not modify an
interpreter's namespace. Helpers accept native BinaryView and Function objects.
Search, rendering, and reference results are JSON-serializable dictionaries;
``resolve_function`` returns a native Function for further scripting.

Results have ``offset``, ``total``, and ``next_offset`` (None on the last page).
List offsets count items; decompilation offsets count Unicode characters.
Pagination describes the current analysis snapshot, not a retained result: keep
analysis and settings stable while paging. No helper saves or modifies user data.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .binaryview import BinaryView
    from .function import Function

__all__ = [
    "view_info",
    "list_sections",
    "search_functions",
    "resolve_function",
    "decompile_function",
    "function_callers",
    "function_callees",
]


def _validate_page(offset: int, limit: int, maximum: int = 1000) -> None:
    if type(offset) is not int or offset < 0:
        raise ValueError("offset must be a nonnegative integer")
    if type(limit) is not int or not 1 <= limit <= maximum:
        raise ValueError(f"limit must be an integer between 1 and {maximum}")


def _page(items: list, offset: int, limit: int) -> dict[str, Any]:
    end = min(offset + limit, len(items))
    return {
        "items": items[offset:end],
        "offset": offset,
        "total": len(items),
        "next_offset": end if end < len(items) else None,
    }


def _function_names(function: Function) -> tuple[str, ...]:
    symbol = function.symbol
    return symbol.short_name, symbol.full_name, symbol.raw_name


def _function_summary(function: Function) -> dict[str, Any]:
    symbol = function.symbol
    return {
        "address": hex(function.start),
        "arch": function.arch.name,
        "platform": function.platform.name,
        "name": symbol.full_name,
        "short_name": symbol.short_name,
        "raw_name": symbol.raw_name,
    }


def view_info(view: BinaryView) -> dict[str, Any]:
    """Describe a loaded view without loading files or waiting for analysis.

    ``length`` is the view's address span; ``raw_length`` is the length of the
    backing Raw view, or None when absent. Neither is the on-disk database size.
    Architecture and platform are None for views without those defaults.
    Counts and ``analysis_state`` reflect the current analysis snapshot.
    """
    raw = view.file.raw
    return {
        "filename": view.file.original_filename,
        "view_type": view.view_type,
        "arch": view.arch.name if view.arch else None,
        "platform": view.platform.name if view.platform else None,
        "start": hex(view.start),
        "end": hex(view.end),
        "length": view.length,
        "raw_length": raw.length if raw is not None else None,
        "entry_point": hex(view.entry_point),
        "analysis_state": view.analysis_state.name,
        "function_count": len(view.functions),
        "section_count": len(view.sections),
    }


def list_sections(view: BinaryView, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
    """List sections ordered by start address and name, with end-exclusive ranges.

    ``view.sections`` is a name-to-Section mapping; this returns JSON summaries
    of its values. ``limit`` must be between 1 and 1000. Does not wait for analysis.
    """
    _validate_page(offset, limit)
    sections = sorted(view.sections.values(), key=lambda section: (section.start, section.name))
    result = _page(sections, offset, limit)
    result["items"] = [
        {
            "name": section.name,
            "start": hex(section.start),
            "end": hex(section.end),
            "length": section.length,
            "semantics": section.semantics.name,
        }
        for section in result["items"]
    ]
    return result


def search_functions(view: BinaryView, query: str = "", *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
    """Search short, full, and raw function names by case-insensitive substring.

    An empty query lists functions. Results are ordered by address, architecture,
    and platform. Imported stubs and implementations remain separate candidates.
    ``limit`` must be between 1 and 1000; only the selected page is summarized.
    ``total_bytes`` sums basic-block lengths (including overlaps), not the
    function's address span or its size on disk. ``basic_block_count`` counts
    the native basic blocks. Metrics are computed only for the selected page.
    This does not wait for background analysis; wait on the view first if needed.
    """
    _validate_page(offset, limit)
    query = query.casefold()
    matches = [f for f in view.functions if not query or any(query in name.casefold() for name in _function_names(f))]
    matches.sort(key=lambda f: (f.start, f.arch.name, f.platform.name))

    result = _page(matches, offset, limit)
    result["items"] = [
        {**_function_summary(f), "total_bytes": f.total_bytes, "basic_block_count": len(f.basic_blocks)}
        for f in result["items"]
    ]
    return result


def resolve_function(
    view: BinaryView, identifier: int | str, *, arch: str | None = None, platform: str | None = None
) -> Function:
    """Resolve an exact function start or exact, case-sensitive symbol name.

    Addresses may be integers or hexadecimal strings starting with ``0x``.
    Optional architecture and platform names disambiguate overlapping functions.
    Raises LookupError when absent and ValueError when ambiguous; never silently
    selects the first implementation, import stub, or platform variant.
    """
    if isinstance(identifier, str) and identifier.lower().startswith("0x"):
        identifier = int(identifier, 16)

    if type(identifier) is int:
        candidates = view.get_functions_at(identifier)
    elif isinstance(identifier, str):
        candidates = [f for f in view.functions if identifier in _function_names(f)]
    else:
        raise TypeError("identifier must be a function address or symbol name")

    matches = [
        f
        for f in candidates
        if (arch is None or f.arch.name == arch) and (platform is None or f.platform.name == platform)
    ]
    if not matches:
        raise LookupError("No matching function; use search_functions to find candidates")
    if len(matches) != 1:
        raise ValueError(
            "Ambiguous function; select an exact address, architecture, and platform from search_functions"
        )

    return matches[0]


def decompile_function(function: Function, *, offset: int = 0, limit: int = 12000) -> dict[str, Any]:
    """Render a page of Pseudo C, requesting the function's analysis first.

    Run on a scripting thread or a separate Python thread, not the UI or a core
    worker thread, since this waits for analysis. ``limit`` counts Unicode
    characters (1 to 64000), including newlines. ``next_offset`` resumes even
    within a very long line.
    Raises RuntimeError when the representation is unavailable; object reprs and
    loading placeholders are not returned as successful decompilation.
    """
    _validate_page(offset, limit, 64000)
    function.request_advanced_analysis_data()
    try:
        function.view.update_analysis_and_wait()
        representation = function.pseudo_c
        if representation is None:
            raise RuntimeError("Pseudo C is unavailable for this function")
        text = str(representation)
        if not text:
            raise RuntimeError("Pseudo C is unavailable for this function")
    finally:
        function.release_advanced_analysis_data()

    end = min(offset + limit, len(text))
    return {
        "function": _function_summary(function),
        "signature": str(function),
        "language": "Pseudo C",
        "text": text[offset:end],
        "offset": offset,
        "total": len(text),
        "next_offset": end if end < len(text) else None,
    }


def function_callers(function: Function, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
    """List known callers with source function identities and call-site addresses.

    Includes the calls, tail calls, and jumps reported by Binary Ninja's caller
    analysis. Missing references do not prove a function is unreachable.
    ``limit`` must be between 1 and 1000. This does not wait for analysis.
    """
    _validate_page(offset, limit)
    references = sorted(
        function.view.get_callers(function.start),
        key=lambda ref: (ref.address, ref.arch.name if ref.arch else "", ref.function.start if ref.function else 0),
    )
    result = _page(references, offset, limit)
    result["items"] = [
        {
            "call_site": hex(ref.address),
            "arch": ref.arch.name if ref.arch else None,
            "function": _function_summary(ref.function) if ref.function else None,
        }
        for ref in result["items"]
    ]
    return result


def function_callees(function: Function, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
    """List possible call sites and their known target addresses.

    Each known target is a separate item. An unresolved site has ``target: None``;
    it is never omitted or assigned a target based on a symbol name. Possible
    sites include indirect jumps, and known targets are analysis results, not
    proof of runtime dispatch. ``limit`` must be between 1 and 1000. This does not
    wait for analysis.
    """
    _validate_page(offset, limit)
    view = function.view
    sites = sorted(function.call_sites, key=lambda ref: (ref.address, ref.arch.name if ref.arch else ""))
    targets = [
        (ref, target)
        for ref in sites
        for target in (sorted(set(view.get_callees(ref.address, function, ref.arch))) or [None])
    ]
    result = _page(targets, offset, limit)
    items = []
    for ref, target in result["items"]:
        symbol = view.get_symbol_at(target) if target is not None else None
        items.append(
            {
                "call_site": hex(ref.address),
                "arch": ref.arch.name if ref.arch else None,
                "target": hex(target) if target is not None else None,
                "name": symbol.full_name if symbol else None,
            }
        )
    result["items"] = items
    return result
