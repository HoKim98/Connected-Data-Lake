# Python: urllib 요청

```sh
just example python-urllib --gateway /mnt/build/front-standin/fs-qwen
```

[guest/main.py](guest/main.py)는 표준 라이브러리 `urllib.request`로
`http://127.0.0.1:8000/v1/chat/completions`에 chat completion 요청
(`furiosa-ai/Qwen2.5-0.5B-Instruct`)을 보내고 답을 출력합니다.

`--gateway <fs-root>`는 실행 전에 모델 배포 레코드를 담은 저장소로
`wasm-direct gateway`를 시작하고, 프로그램이 끝나면 멈춥니다. 요청은
`_socket`과 eDMA socket ring을 거쳐 gateway에 닿습니다.
