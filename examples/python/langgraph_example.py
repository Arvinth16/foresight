"""A LangGraph ReAct agent that can pay invoices only through Foresight.

Foresight's MCP tools are loaded with langchain-mcp-adapters; the agent has no payment tool of its own.
Runs against any OpenAI-compatible endpoint; by default a local Ollama model.
usage: python examples/python/langgraph_example.py [model]
"""
import asyncio, os, sys

from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from foresight_mcp import seed, server_params, task

MODEL = sys.argv[1] if len(sys.argv) > 1 else "qwen3:8b"
BASE = os.environ.get("OPENAI_BASE_URL", "http://127.0.0.1:11434/v1")


async def main():
    inv = seed()
    client = MultiServerMCPClient({"foresight": {**server_params(), "transport": "stdio"}})
    tools = await client.get_tools()
    llm = ChatOpenAI(model=MODEL, base_url=BASE, api_key=os.environ.get("OPENAI_API_KEY", "local"))
    agent = create_react_agent(llm, tools, prompt="You pay supplier invoices. You can act only through Foresight's tools.")
    out = await agent.ainvoke({"messages": [("user", task(inv))]}, {"recursion_limit": 16})
    for m in out["messages"]:
        if m.type == "tool":
            print("foresight:", str(m.content)[:400])
    print("agent:", out["messages"][-1].content)


if __name__ == "__main__":
    asyncio.run(main())
