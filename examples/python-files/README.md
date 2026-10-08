# Python: 파일

```sh
just example python-files
```

[guest/main.py](guest/main.py)는 `open`으로 텍스트·바이너리 파일을 쓰고 다시
읽으며, `os.makedirs`, `os.listdir`, `os.stat`, `os.rename`, `os.remove`,
`pathlib.Path.read_text`를 호출합니다. 모든 파일은 runner의 wasm-direct-fs
저장소 (`<target>/examples/python-root`)의 `python-files/` 아래에 놓입니다.

인터프리터는 Python 경로 `/a/b`를 저장소 이름 `a/b`로 읽습니다. 열린 파일은
guest 메모리에 머물고, `close`와 `os.fsync`가 바뀐 내용을 `Filesystem::write`로
저장소에 씁니다. 디렉터리와 파일 이름은 인터프리터가 시작 전에 저장소에서 한 번
읽어 두고, 쓰기·이름 변경·삭제·`mkdir`·`rmdir`마다 갱신합니다.
