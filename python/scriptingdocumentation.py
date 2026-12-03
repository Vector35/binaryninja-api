"""Documentation for the Python scripting provider, indexed from the installed API source."""

import ast
import re
from functools import lru_cache
from pathlib import Path

from .enums import ScriptingDocumentationMode


_OVERVIEW = """A fresh scripting instance runs an interactive Python command or a Python script file.
For an MCP job, pass a complete interactive statement as `command` or the path of a
file on the Binary Ninja host as `filename`. Use `filename` for a script with several
top-level statements.

If you supply the optional MCP `binary` handle, the instance exposes that BinaryView
as `bv` and `current_view`. A job without a binary handle can open a file with
`binaryninja.load`. MCP jobs do not automatically inherit the GUI selection, so use
explicit addresses when a script needs a location.

For example, with a supplied BinaryView, use `print(bv.start)`. To open a file from
a script, use `with binaryninja.load(path) as view:` and work with `view`.

Use search to find API topics and read to look up a topic's signature and docstring.
The catalog covers the public Python API definitions shipped in this installation.
"""

_SEARCH_LIMIT = 12
_DOCUMENTATION_LIMIT = 12_000
_SEARCH_TERMS = re.compile(r"\w+")
_STOP_WORDS = frozenset(("a", "an", "at", "for", "how", "in", "of", "the", "to"))
_SEARCH_ALIASES = {"addr": "address", "find": "get", "gets": "get"}
_DEFINITIONS = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def _add_topics(body, prefix, topics):
	for node in body:
		if not isinstance(node, _DEFINITIONS) or node.name.startswith("_"):
			continue

		topic = f"{prefix}.{node.name}"
		doc = ast.get_docstring(node) or ""
		if isinstance(node, ast.ClassDef):
			bases = ", ".join(ast.unparse(base) for base in node.bases)
			signature = f"class {node.name}({bases})" if bases else f"class {node.name}"
			_add_topics(node.body, topic, topics)
		else:
			signature = f"{node.name}({ast.unparse(node.args)})"
			if node.returns is not None:
				signature += f" -> {ast.unparse(node.returns)}"
			if isinstance(node, ast.AsyncFunctionDef):
				signature = f"async {signature}"

		# Keep the documented getter when a property setter repeats its name.
		if topic not in topics or (doc and not topics[topic]["documentation"]):
			topics[topic] = {"topic": topic, "signature": signature, "documentation": doc}


@lru_cache(maxsize=1)
def _catalog():
	package = Path(__file__).parent
	topics = {}
	reexports = set()
	for path in sorted(package.rglob("*.py")):
		parts = path.relative_to(package).with_suffix("").parts
		module = parts[:-1] if parts[-1] == "__init__" else parts
		if any(part.startswith("_") for part in module) or path == Path(__file__):
			continue
		if path.parent != package and not (path.parent / "__init__.py").is_file():
			continue
		tree = ast.parse(path.read_bytes(), filename=str(path))
		prefix = ".".join(("binaryninja", *module))
		doc = ast.get_docstring(tree)
		if doc:
			topics[prefix] = {"topic": prefix, "signature": "", "documentation": doc}
		_add_topics(tree.body, prefix, topics)
		if not module:
			reexports.update(
				f"binaryninja.{node.module}"
				for node in tree.body
				if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module
				and any(alias.name == "*" for alias in node.names)
			)

	aliases = {}
	for topic in topics:
		for module in reexports:
			if topic.startswith(module + "."):
				alias = "binaryninja" + topic[len(module):]
				if alias in aliases:
					aliases[alias] = None
				else:
					aliases[alias] = topic
	return topics, aliases


def _terms(text):
	return {
		_SEARCH_ALIASES.get(term, term)
		for term in _SEARCH_TERMS.findall(text.casefold().replace("_", " "))
		if term not in _STOP_WORDS
	}


def _search(topics, query):
	normalized = query.casefold().replace("_", " ")
	terms = _terms(query)
	if not terms:
		return []
	matches = []
	for topic, entry in topics.items():
		name = topic.casefold().replace("_", " ")
		leaf = name.rsplit(".", 1)[-1]
		name_hits = len(terms & _terms(leaf))
		coverage = len(terms & (_terms(name) | _terms(entry["documentation"])))
		if coverage:
			score = (normalized == name or normalized == leaf, normalized in name, coverage, name_hits)
			matches.append((score, topic))

	matches.sort(key=lambda item: tuple(-score for score in item[0]) + (item[1],))
	return [
		{
			"topic": topic,
			"signature": topics[topic]["signature"],
			"summary": topics[topic]["documentation"].partition("\n")[0][:240],
		}
		for _, topic in matches[:_SEARCH_LIMIT]
	]


def get_documentation(mode, query, version):
	"""Return a documentation result without importing inspected modules or evaluating a query."""
	if mode == ScriptingDocumentationMode.ScriptingDocumentationOverview:
		return {"topic": "overview", "version": version, "documentation": _OVERVIEW}

	topics, aliases = _catalog()
	if mode == ScriptingDocumentationMode.ScriptingDocumentationSearch:
		return {"version": version, "matches": _search(topics, query.strip())}
	if mode == ScriptingDocumentationMode.ScriptingDocumentationRead:
		if query == "overview":
			return {"topic": "overview", "version": version, "documentation": _OVERVIEW}
		entry = topics.get(query) or topics.get(aliases.get(query))
		if entry is None:
			return {"errorCode": "documentation_topic_not_found", "errorMessage": "Unknown documentation topic."}
		doc = entry["documentation"]
		return {
			**entry,
			"version": version,
			"documentation": doc[:_DOCUMENTATION_LIMIT],
			"truncated": len(doc) > _DOCUMENTATION_LIMIT,
		}
	return None
