from furiosa_llm import LLM, SamplingParams

llm = LLM("furiosa-ai/Qwen2.5-0.5B-Instruct")

sampling_params = SamplingParams(min_tokens=10, top_p=0.3, top_k=100)

prompts = ["Say this is a test"]
response = llm.generate(prompts, sampling_params)

print(response[0].outputs[0].text)
