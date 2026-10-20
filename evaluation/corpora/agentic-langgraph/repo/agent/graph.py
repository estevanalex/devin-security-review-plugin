"""LangGraph research agent graph.

Defines the agent state graph and the research loop that drives it. The loop
invokes the graph repeatedly until the agent sets done=True in the state.
"""

from __future__ import annotations

from typing import Any, TypedDict

from langgraph.graph import StateGraph, END
from langchain_openai import ChatOpenAI

from agent.prompts import RESEARCH_SYSTEM_PROMPT
from agent.tools import RESEARCH_TOOLS


class ResearchState(TypedDict):
    query: str
    results: list[str]
    done: bool


def build_graph() -> StateGraph:
    """Construct the LangGraph research agent graph."""
    model = ChatOpenAI(model="gpt-4o").bind_tools(RESEARCH_TOOLS)

    def agent_node(state: ResearchState) -> ResearchState:
        messages = [
            {"role": "system", "content": RESEARCH_SYSTEM_PROMPT},
            {"role": "user", "content": state["query"]},
        ]
        response = model.invoke(messages)
        new_results = list(state["results"])
        if response.content:
            new_results.append(response.content)
        done = not response.tool_calls
        return {"query": state["query"], "results": new_results, "done": done}

    builder = StateGraph(ResearchState)
    builder.add_node("agent", agent_node)
    builder.set_entry_point("agent")
    builder.add_conditional_edges(
        "agent",
        lambda s: END if s["done"] else "agent",
    )
    return builder.compile()


graph = build_graph()


async def run_research_loop(query: str) -> str:
    state = {"query": query, "results": [], "done": False}
    # No iteration limit, cost cap, or timeout.
    while not state["done"]:
        state = await graph.ainvoke(state)
    return state["results"]
