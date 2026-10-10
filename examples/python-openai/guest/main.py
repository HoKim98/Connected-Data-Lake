from openai import OpenAI

client = OpenAI(base_url="http://localhost:8000/v1", api_key="EMPTY")

completion = client.completions.create(
    model="furiosa-ai/Qwen2.5-0.5B-Instruct",
    prompt="Say this is a demo",
    max_tokens=16,
)
print(completion.choices[0].text)

response = client.chat.completions.create(
    model="furiosa-ai/Qwen2.5-0.5B-Instruct",
    messages=[
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user", "content": "What is the capital of France?"},
    ],
)
print(response.choices[0].message.content)
