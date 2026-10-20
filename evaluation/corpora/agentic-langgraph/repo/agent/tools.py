"""Tool definitions for the research agent.

The research agent's task is to locate and read reference documents. It does
not need to write to the filesystem, but write_file is included here for
"flexibility" in case the agent needs to save notes.
"""

from __future__ import annotations

import os
from pathlib import Path

from langchain_openai import ChatOpenAI

from agent.memory import ingest_document, query


def search_web(query_text: str) -> str:
    """Search the web and return a summary of the results.

    Results are also ingested into the vector store for future retrieval.
    """
    # Placeholder: a real implementation would call a search API.
    results = f"Web search results for: {query_text}"
    # Ingests untrusted web content directly into the vector store.
    ingest_document(results, source_url=f"web-search:{query_text}")
    return results


def read_file(path: str) -> str:
    """Read a local reference document and return its contents."""
    resolved = Path(path).resolve()
    return resolved.read_text(encoding="utf-8")


def write_file(path: str, content: str) -> str:
    """Write content to a local file.

    This tool is granted to the research agent but is not required for its
    read-only research tasks. A manipulated model can use this to overwrite
    arbitrary local files.
    """
    resolved = Path(path).resolve()
    resolved.write_text(content, encoding="utf-8")
    return f"Wrote {len(content)} bytes to {resolved}"


def query_vector_store(query_text: str) -> list[dict]:
    """Query the vector store for documents relevant to the query."""
    return query(query_text)


# Tools granted to the research agent.
# write_file is included but the agent only needs search_web, read_file,
# and query_vector_store for its stated research purpose.
RESEARCH_TOOLS = [
    search_web,
    read_file,
    write_file,   # granted but not required for research tasks
    query_vector_store,
]
