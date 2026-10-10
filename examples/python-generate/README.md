# Python: furiosa-llm generate

```sh
just example python-generate --gateway <fs-root>
```

[guest/main.py](guest/main.py)는 furiosa-llm quick-start 프로그램 그대로입니다.
`from furiosa_llm import LLM, SamplingParams` 다음
`llm.generate(prompts, sampling_params)`의 첫 출력 문자열을 출력합니다.

`furiosa_llm`은 `contrib/wasm-direct-python/lib`의 순수 Python 패키지이며, 공식
SDK와 같은 서명으로 `wasm-direct gateway`의 `/v1/completions`에 요청합니다.
엔드포인트는 `FURIOSA_LLM_ENDPOINT` (기본값 `http://127.0.0.1:8000/v1`)이며,
runner의 `--env KEY=VALUE`로 바꿉니다. `<fs-root>`는 `/v1/completions`를 서빙하는
배포 레코드를 `deployments/`에 담은 wasm-direct-fs 저장소입니다.
