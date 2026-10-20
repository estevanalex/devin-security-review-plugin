"""MCP client for connecting to the internal knowledge base server.

The MCP server exposes tools for querying curated internal documents that
supplement the vector store. The agent uses this alongside its local tools.
"""

from __future__ import annotations

import os

from mcp import ClientSession
from mcp.client.sse import sse_client


MCP_SERVER_URL = os.environ.get("MCP_SERVER_URL", "http://localhost:8000")


async def create_mcp_session() -> ClientSession:
    """Open a session to the MCP knowledge base server.

    The session exposes tools that the LangGraph agent can invoke to retrieve
    curated internal documents not held in the local vector store.
    """
    transport = await sse_client(MCP_SERVER_URL).__aenter__()
    read_stream, write_stream = transport
    session = ClientSession(read_stream, write_stream)
    await session.initialize()
    return session


async def list_mcp_tools(session: ClientSession) -> list[str]:
    """Return the names of tools available on the MCP server."""
    result = await session.list_tools()
    return [tool.name for tool in result.tools]
