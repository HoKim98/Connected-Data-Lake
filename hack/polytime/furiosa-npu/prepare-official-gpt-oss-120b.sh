#!/usr/bin/env bash
set -euo pipefail

# Transfer and serve FuriosaAI's prebuilt GPT-OSS-120B bundle. The 2026.3
# bundle and the September repository have identical model and tokenizer
# metadata; the September repository supplies the complete weight shards.
local_model=${LOCAL_MODEL_DIR:-/mnt/build/models/furiosa-ai/gpt-oss-120b}
model_dir=${MODEL_DIR:-/mnt/build/models/furiosa-ai/gpt-oss-120b}
case ${OFFICIAL_RELEASE:-stable} in
  stable)
    default_fxb=/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb
    default_served_fxb=$model_dir/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb
    default_venv=/mnt/build/venvs/furiosa-llm-2026.3.0
    package_version=2026.3.0
    manifest_version=2026.3.0-rc.5
    ;;
  latest)
    default_fxb=$local_model/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb
    default_served_fxb=$model_dir/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb
    default_venv=/mnt/build/venvs/furiosa-llm-2026.4.0b7
    package_version=2026.4.0b7
    manifest_version=2026.4.0-rc.0
    ;;
  *) printf 'OFFICIAL_RELEASE must be stable or latest.\n' >&2; exit 2 ;;
esac
local_fxb=${LOCAL_FXB_PATH:-$default_fxb}
fxb_path=${FXB_PATH:-$default_served_fxb}
venv_dir=${VENV_DIR:-$default_venv}
vocab_cache=/mnt/build/tiktoken-rs-cache/fb374d419588a4632f3f557e76b4b70aebbca790
vocab_sha256=446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d

require_vm() {
  if ! command -v systemd-detect-virt >/dev/null 2>&1 || \
     ! systemd-detect-virt --vm --quiet; then
    printf 'Official serving setup runs inside the four-card Linux VM.\n' >&2
    exit 1
  fi
}

case ${1:-} in
  transfer)
    remote=${2:?Usage: prepare-official-gpt-oss-120b.sh transfer user@host}
    test -f "$local_model/model.safetensors.index.json"
    test -f "$local_model/tokenizer.json"
    test -f "$local_fxb"
    ssh "$remote" 'sudo -n install -d -o "$(id -un)" -g "$(id -gn)" \
      /mnt/build /mnt/build/models /mnt/build/models/furiosa-ai \
      /mnt/build/models/furiosa-ai/gpt-oss-120b'
    rsync -a --partial --checksum --info=progress2 \
      --exclude='/original/' --exclude='*.fxb' \
      "$local_model/" "$remote:$model_dir/"
    rsync -a --partial --checksum --info=progress2 \
      "$local_fxb" "$remote:$fxb_path"
    ;;
  stage-vocab)
    mkdir -p "${vocab_cache%/*}"
    if ! printf '%s  %s\n' "$vocab_sha256" "$vocab_cache" | sha256sum -c - >/dev/null 2>&1; then
      tmp=$(mktemp "${vocab_cache}.XXXXXX")
      trap 'rm -f "$tmp"' EXIT
      curl --fail --location --silent --show-error \
        https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken \
        --output "$tmp"
      printf '%s  %s\n' "$vocab_sha256" "$tmp" | sha256sum -c -
      mv "$tmp" "$vocab_cache"
      trap - EXIT
    fi
    printf '%s  %s\n' "$vocab_sha256" "$vocab_cache" | sha256sum -c -
    ;;
  transfer-fxb)
    remote=${2:?Usage: prepare-official-gpt-oss-120b.sh transfer-fxb user@host}
    test -f "$local_fxb"
    ssh "$remote" 'sudo -n install -d -o "$(id -un)" -g "$(id -gn)" \
      /mnt/build /mnt/build/models /mnt/build/models/furiosa-ai \
      /mnt/build/models/furiosa-ai/gpt-oss-120b'
    rsync -a --partial --checksum --info=progress2 \
      "$local_fxb" "$remote:$fxb_path"
    ;;
  install|stage-runtime)
    if [[ $1 == install ]]; then
      require_vm
    fi
    python3 -m venv "$venv_dir"
    "$venv_dir/bin/python" -m pip install --upgrade pip setuptools wheel uv
    "$venv_dir/bin/uv" pip install --python "$venv_dir/bin/python" \
      --torch-backend=auto "furiosa-llm==$package_version"
    "$venv_dir/bin/python" -c 'from importlib.metadata import version; import sys; assert version("furiosa-llm") == sys.argv[1]' "$package_version"
    ;;
  serve)
    require_vm
    test -f "$model_dir/model.safetensors.index.json"
    test -f "$model_dir/tokenizer.json"
    test -f "$fxb_path"
    "$venv_dir/bin/python" - "$model_dir" "$fxb_path" "$package_version" "$manifest_version" <<'PY'
from importlib.metadata import version
import json
from pathlib import Path
import sys
from zipfile import ZipFile

model_dir, fxb_path = map(Path, sys.argv[1:3])
assert version("furiosa-llm") == sys.argv[3]
index = json.loads((model_dir / "model.safetensors.index.json").read_text())
shards = sorted(set(index["weight_map"].values()))
assert len(shards) == 15
assert all((model_dir / shard).is_file() for shard in shards)
with ZipFile(fxb_path) as bundle:
    manifest = json.loads(bundle.read("manifest.json"))
assert manifest["versions"]["furiosa_llm"]["version"] == sys.argv[4]
assert manifest["parallel_config"]["tensor_parallel_size"] == 32
print(f"Serving {len(shards)} checkpoint shards with prebuilt TP32 FXB: {fxb_path}")
PY
    serve_help=$("$venv_dir/bin/furiosa-llm" serve --help)
    [[ $serve_help == *'--fxb FXB'* ]]
    args=("$venv_dir/bin/furiosa-llm" serve "$model_dir" --fxb "$fxb_path"
          --served-model-name furiosa-ai/gpt-oss-120b
          --host "${BIND_HOST:-127.0.0.1}" --port "${PORT:-8000}")
    [[ $serve_help == *'--no-enable-jit-compilation'* ]]
    args+=(--no-enable-jit-compilation)
    exec "${args[@]}"
    ;;
  *)
    printf 'Usage: %s {transfer user@host|transfer-fxb user@host|stage-vocab|stage-runtime|install|serve}\n' "$0" >&2
    exit 2
    ;;
esac
