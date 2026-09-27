"""Stage a tied-embedding safetensors checkpoint for the v3 serving ABI."""

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path


def stage(source: Path, target: Path, existing: str, alias: str) -> None:
    if target.is_dir() and (target / "model.safetensors").is_file():
        return
    files = list(source.rglob("model.safetensors"))
    if len(files) != 1:
        raise ValueError(f"expected one source model.safetensors, found {len(files)}")
    original = files[0]
    config = json.loads((source / "config.json").read_text())
    with original.open("rb") as stream:
        header_length = int.from_bytes(stream.read(8), "little")
        header = json.loads(stream.read(header_length))
        if existing not in header or alias in header:
            raise ValueError("tied embedding source keys differ")
        data_start = 8 + header_length
        data_length = original.stat().st_size - data_start
        first, last = header[existing]["data_offsets"]
        if first < 0 or last > data_length or first >= last:
            raise ValueError("tied embedding tensor extent differs")
        header[alias] = {
            "dtype": header[existing]["dtype"],
            "shape": header[existing]["shape"],
            "data_offsets": [data_length, data_length + last - first],
        }
        encoded = json.dumps(header, separators=(",", ":")).encode()
        encoded += b" " * (-len(encoded) % 8)
        target.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".{target.name}.", dir=target.parent))
        try:
            with (staging / "model.safetensors").open("xb") as output:
                output.write(len(encoded).to_bytes(8, "little"))
                output.write(encoded)
                stream.seek(data_start)
                shutil.copyfileobj(stream, output, length=16 << 20)
                stream.seek(data_start + first)
                remaining = last - first
                while remaining:
                    block = stream.read(min(16 << 20, remaining))
                    if not block:
                        raise ValueError("tied embedding tensor bytes truncated")
                    output.write(block)
                    remaining -= len(block)
            rope = config.get("rope_parameters", {}).get("rope_theta")
            if rope is not None:
                config["rope_theta"] = rope
            (staging / "config.json").write_text(json.dumps(config, indent=2) + "\n")
            for name in ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja"):
                item = source / name
                if item.is_file():
                    (staging / name).symlink_to(item)
            os.replace(staging, target)
        except BaseException:
            shutil.rmtree(staging)
            raise


if __name__ == "__main__":
    stage(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
