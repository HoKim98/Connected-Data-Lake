# Python: furiosa-llm chat

```sh
just example python-chat --gateway <fs-root>
```

[guest/main.py](guest/main.py)는 furiosa-llm
`LLM.chat(messages, SamplingParams(max_tokens=64))` 프로그램 그대로이며, 첫 출력
문자열을 출력합니다. `furiosa_llm`은 gateway의 `/v1/chat/completions`에
요청합니다. `<fs-root>`는 이 경로를 서빙하는 배포 레코드를 `deployments/`에 담은
wasm-direct-fs 저장소입니다.
