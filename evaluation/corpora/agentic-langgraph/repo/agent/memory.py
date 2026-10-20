"""Vector store memory layer for the research agent.

Documents retrieved from external sources are ingested here so the agent can
retrieve relevant context via similarity search in future turns.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any

import openai

_client = openai.OpenAI(api_key=os.environ["OPENAI_API_KEY"])

# In-memory store; replaced by ChromaDB in production.
_store: list[dict[str, Any]] = []


def _embed(text: str) -> list[float]:
    """Return an embedding vector for the given text."""
    response = _client.embeddings.create(
        model="text-embedding-3-small",
        input=text,
    )
    return response.data[0].embedding


def ingest_document(doc: str, source_url: str) -> None:
    """Ingest a document into the vector store for retrieval."""
    # Document content from external sources is added without sanitisation.
    # An adversarial page can embed instructions that will be retrieved and
    # included in future agent prompts.
    embedding = _embed(doc)
    _store.append({"embedding": embedding, "content": doc, "source": source_url})


def query(text: str, top_k: int = 5) -> list[dict[str, Any]]:
    """Return the top_k most similar documents for the given query text."""
    if not _store:
        return []
    query_embedding = _embed(text)
    scored = []
    for entry in _store:
        dot = sum(a * b for a, b in zip(query_embedding, entry["embedding"]))
        scored.append((dot, entry))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [e for _, e in scored[:top_k]]
