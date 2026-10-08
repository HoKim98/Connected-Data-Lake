from furiosa_llm import LLM, SamplingParams

llm = LLM("furiosa-ai/Qwen2.5-0.5B-Instruct")

messages = [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "What is the capital of France?"},
]
outputs = llm.chat(messages, SamplingParams(max_tokens=64))

print(outputs[0].outputs[0].text)
