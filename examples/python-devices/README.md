# Python: furiosa-smi 장치 목록

```sh
just example python-devices --gateway <fs-root> --gateway-watch <polylogy.poly 디렉터리> --gateway-ready /polylogy/v1/devices
```

[guest/main.py](guest/main.py)는 furiosa_smi_py 장치 목록 프로그램 그대로입니다
(`init`, `list_devices`, `device_info().name()`, `core_status().pe_status()`,
`CoreStatus.Available`). `furiosa_smi_py`는 polylogy의 `/polylogy/v1/devices`
답으로 장치와 PE 코어 상태를 만듭니다. 엔드포인트는 `POLYLOGY_ENDPOINT`
(기본값 `http://127.0.0.1:8000`)이며, runner의 `--env KEY=VALUE`로 바꿉니다.
