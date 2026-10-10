# Python: AsyncOpenAI 스트리밍

```sh
just example python-openai-stream --gateway <fs-root>
```

[guest/main.py](guest/main.py)는 AsyncOpenAI 스트리밍 프로그램 그대로입니다.
`asyncio.run` 안에서 `stream=True` chat 요청을 보내고,
`async for chunk in stream`으로 받은 조각을 차례로 출력합니다. 응답은 gateway의
server-sent event 줄로 도착합니다. `<fs-root>`는 `/v1/chat/completions`를 서빙하는
배포 레코드를 `deployments/`에 담은 wasm-direct-fs 저장소입니다.
