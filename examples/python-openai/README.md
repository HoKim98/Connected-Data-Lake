# Python: OpenAI 클라이언트

```sh
just example python-openai --gateway /mnt/build/front-standin/fs-qwen
```

[guest/main.py](guest/main.py)는 동기 OpenAI 클라이언트 프로그램 그대로입니다
(`base_url="http://localhost:8000/v1"`). `completions.create`와
`chat.completions.create`의 답을 차례로 출력합니다. `openai`는
`contrib/wasm-direct-python/lib`의 순수 Python 패키지이며 `http.client`로
gateway에 요청합니다.
