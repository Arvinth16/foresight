"""An OpenAI Agents SDK agent that can pay invoices only through Foresight.

The agent gets Foresight's MCP tools and no payment tool of its own. Runs against any OpenAI-compatible
endpoint; by default a local Ollama model, so no API key is needed.
usage: python examples/python/openai_agents_example.py [model]
"""
import asyncio, os, sys

from agents import Agent, OpenAIChatCompletionsModel, Runner, set_tracing_disabled
from agents.mcp import MCPServerStdio
from openai import AsyncOpenAI

from foresight_mcp import seed, server_params, task

MODEL = sys.argv[1] if len(sys.argv) > 1 else "qwen3:8b"
BASE = os.environ.get("OPENAI_BASE_URL", "http://127.0.0.1:11434/v1")


async def main():
    set_tracing_disabled(True)
    inv = seed()
    llm = OpenAIChatCompletionsModel(model=MODEL, openai_client=AsyncOpenAI(base_url=BASE, api_key=os.environ.get("OPENAI_API_KEY", "local")))
    async with MCPServerStdio(params=server_params(), name="foresight", client_session_timeout_seconds=60) as foresight:
        agent = Agent(name="payables", model=llm, mcp_servers=[foresight],
                      instructions="You pay supplier invoices. You can act only through Foresight's tools.")
        result = await Runner.run(agent, task(inv), max_turns=8)
    for item in result.new_items:
        if item.type == "tool_call_output_item":
            print("foresight:", str(item.output)[:400])
    print("agent:", result.final_output)


if __name__ == "__main__":
    asyncio.run(main())
