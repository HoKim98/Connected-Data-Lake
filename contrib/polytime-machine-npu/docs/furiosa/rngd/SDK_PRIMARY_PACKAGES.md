# Ready SDK primary package files

2026-09-28 UTC의 지정 package roots에서 ready SDK는2026.3.0과2026.4.0b7 두계열이다.
b15/RC/newer wheel·METADATA·native `.so` 발견 수는0이다. 이 범위의 package 파일 조회를 완료했다.
외부 배포 경계는 [SDK_SAMPLER_DISTRIBUTION.md](SDK_SAMPLER_DISTRIBUTION.md)에 이어진다.

원격은 `furiosa-npu-sandbox`, S=`/mnt/build/venvs/furiosa-llm-<SDK>/lib/python3.12/site-packages`,
U=`/home/ubuntu/.cache/uv/archive-v0`이다.

| SDK | ready native ELF | U의 실제 native package directory |
|---|---|---|
| 2026.3.0 | S/`furiosa/llm_native.cpython-312-x86_64-linux-gnu.so` | `1aXwkVJjChxO58PL` |
| 2026.4.0b7 | S/`furiosa/llm_native.cpython-312-x86_64-linux-gnu.so` | `NKRkTdwFC1jUrabI` |

각 S의 `furiosa_llm`, `furiosa_llm_native`, `furiosa_native_llm_common`, `furiosa_torch_ext`, `furiosa_tcc` METADATA가 같은SDK 값을 제공한다.
3.0의kernels=2026.3.0,models/torch=2026.2.0,smi=2026.1.2이다. b7의native/common/torch-ext/tcc pin은==2026.4.0b7이다.
두native WHEEL의Tag는 `cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64`이다.
SDK3 ELF의 `PyInit_llm_native`=0x275fc40, b7 ELF=0x2966a60이며 둘다GLOBAL FUNC다.
실제 engine Python ABI는 [GPT_SDK3_SERVE.md](GPT_SDK3_SERVE.md)의 NativeLLMEngine 인자 순서를 따른다.

로컬 조회: `/mnt/build/claude-npu`의Furiosa ELF는 `b7/llm_native.cpython-312-x86_64-linux-gnu.so`1개다.
로컬 wheels/packages/venvs/`/home/h/.cache/uv/archive-v0` 경로 존재수는0이다.
원격 wheels/packages/claude-npu/`/home/h/.cache/uv/archive-v0` 경로 존재수는0이며 S와U가 실제 package roots다.
지정 roots의Furiosa wheel/tar/zip 파일 발견수는0이다. U에는위두계열의extracted package가 있다.

```sh
rg --files --hidden -g '*.whl' -g '*.so' -g 'METADATA' /mnt/build/claude-npu | rg 'furiosa|llm_native'
ssh furiosa-npu-sandbox 'find /mnt/build/venvs /home/ubuntu/.cache/uv/archive-v0 -type f \( -iname "furiosa*.whl" -o -iname "furiosa*.tar*" -o -iname "furiosa*.zip" -o -name "llm_native*.so" -o -path "*/furiosa_*.dist-info/METADATA" \) -print'
ssh furiosa-npu-sandbox 'find /mnt/build/venvs /home/ubuntu/.cache/uv/archive-v0 -type f -path "*/furiosa_*.dist-info/METADATA" -exec grep -H -E "^(Name|Version):|^Requires-Dist: furiosa" {} +'
```
