# SDK package route and NPU sampler execution

Public package data read at 2026-09-28 UTC gives stable `furiosa-llm=2026.3.0` and prerelease `2026.4.0b7`. The [PyPI JSON](https://pypi.org/pypi/furiosa-llm/json) and [Simple index](https://pypi.org/simple/furiosa-llm/) both expose one 2026.4 release, b7. Version endpoints `/pypi/furiosa-llm/2026.4.0b15/json` and `/2026.4.0rc0/json` return HTTP404.

The [official quick start](https://developer.furiosa.ai/v2026.4.0/en/get_started/furiosa_llm.html) identifies SDK b15 and gives `uv pip install --prerelease=allow --torch-backend=auto furiosa-llm==2026.4.0b15`. Its install command uses the default Python index. The public metadata above currently supplies b7 for that series.

Direct b7 downloads for Python3.12/x86_64:

| Package | Bytes | Public file |
|---|---:|---|
| furiosa-llm | 432937 | [pure Python URL metadata](https://pypi.org/pypi/furiosa-llm/2026.4.0b7/json) |
| furiosa-llm-native | 62300971 | [cp312 native URL metadata](https://pypi.org/pypi/furiosa-llm-native/2026.4.0b7/json) |
| furiosa-native-llm-common | 52280667 | [cp312 common URL metadata](https://pypi.org/pypi/furiosa-native-llm-common/2026.4.0b7/json) |

The2026-07-20 uploads supply `urls[].filename`/`urls[].url` on `files.pythonhosted.org`. Read-only SSH `furiosa-npu-sandbox` found two `/mnt/build/venvs/` roots: `furiosa-llm-2026.3.0` and `furiosa-llm-2026.4.0b7`. Their installed llm/native/common/torch-ext/tcc METADATA pins the matching SDK and torch2.10.0/torchvision0.25; model package remains2026.2.0. Local `/mnt/build/polytime-npu-work/furiosa-venv/lib/python3.12/site-packages` has the matching b7 set.

The [official Kubernetes guide](https://developer.furiosa.ai/v2026.4.0/en/furiosa_llm/k8s_deployment.html) publishes image `furiosaai/furiosa-llm:latest`. [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/furiosaai/furiosa-llm/tags?page_size=100) lists14tags; `latest` and newest numbered tag2026.3.0 were uploaded2026-06-30. The [official SDK release archive](https://api.github.com/repos/furiosa-ai/furiosa-sdk/releases) exposes older SDK releases with asset count0 in its newest entries.

The [2026.4 release notes](https://developer.furiosa.ai/v2026.4.0/en/whatsnew/release-2026.4.0.html#engine-core-performance) describe CPU top-k/top-p acceleration and NPU-sampling kernel compilation for selected GPT-OSS/Qwen3-MoE presets. They assign sampler execution integration to follow-up work. Thus package acquisition, latest372-role schema loading, and actual sampler submission each have a concrete acceptance boundary.

A ready SDK candidate needs an actual native/common package pair, latest full-sampler schema support and active last-logits→sampler→token submission. `furiosa-llm serve <model> --fxb <own.fxb>` selects the bundle; observed NPU sampler submission establishes decode arithmetic placement.

Current next external input: Furiosa's b15/RC0-or-later native/common wheel URLs or published package index, plus its sampler submission contract. Public install documents supply a default-index command; the endpoints above supply the current downloadable set.
