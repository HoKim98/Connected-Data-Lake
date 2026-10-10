import asyncio

from openai import AsyncOpenAI

client = AsyncOpenAI(api_key="EMPTY", base_url="http://localhost:8000/v1")


async def run():
    stream = await client.chat.completions.create(
        model="furiosa-ai/Qwen2.5-0.5B-Instruct",
        messages=[{"role": "user", "content": "Say this is a demo"}],
        stream=True,
    )
    async for chunk in stream:
        print(chunk.choices[0].delta.content or "", end="", flush=True)
    print()


if __name__ == "__main__":
    asyncio.run(run())
