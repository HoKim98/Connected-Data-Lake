#!/usr/bin/env bash
set -Eeuo pipefail

arm=${1:?Usage: run-qwen-host68-105.sh official|own-v4a|own-v4a-cdev|own-v4-fast-cdev|own-v9-batch|own-v9b-batch-pev3|own-v9c-active-batch|own-v10-inline|own-v4b|own-v5|own-v7|own-v7a|own-v7a-cdev capture|compare}
mode=${2:?Usage: run-qwen-host68-105.sh official|own-v4a|own-v4a-cdev|own-v4-fast-cdev|own-v9-batch|own-v9b-batch-pev3|own-v9c-active-batch|own-v10-inline|own-v4b|own-v5|own-v7|own-v7a|own-v7a-cdev capture|compare}
bench=/mnt/build/driver-latency-host68-benchmark
tool=$bench/bench-official-driver-105.py
reference=/mnt/build/driver-latency-v4a-qwen-vm/benchmark/official-host
official_work=/mnt/build/driver-latency-host68-official-qwen-vm
own_work=/mnt/build/driver-latency-host68-own-v5-qwen-vm
request_sha=9000700cfc2cc3d11eb7863cc53cd8d28da95665c422a9e28ec03ad8170e5f0b

case $arm in
  official)
    work=$official_work
    route=official_driver
    output=$bench/official-105
    module_sha=4b75ffbba1054f88fdd090ac76e80ac02adc9333164feadab5f070096008f55c
    ;;
  own-v5)
    work=$own_work
    route=own_driver
    output=$bench/own-v5-105
    comparison=$bench/own-v5-vs-official-6.8-vm.json
    module_sha=64618e9075395d1b3d9cdd31892b227e9d2970b1327e6c3c0fbe5e876230b478
    ;;
  own-v4a)
    work=/mnt/build/driver-latency-host68-own-v4a-qwen-vm
    route=own_driver
    output=$bench/own-v4a-105
    comparison=$bench/own-v4a-vs-official-6.8-vm.json
    module_sha=a46d4af7d8881184fa5d1bef0d050614341ff77939815a61469d739db39677fb
    ;;
  own-v4a-cdev)
    work=/mnt/build/driver-latency-host68-own-v4a-cdev-qwen-vm
    route=own_driver
    output=$bench/own-v4a-cdev-105
    comparison=$bench/own-v4a-cdev-vs-official-6.8-vm.json
    module_sha=bb119814ec8cfc365a3a5e5bca91aff72c3ab6693ee47a7935a6d820e498f98e
    ;;
  own-v4-fast-cdev)
    work=/mnt/build/driver-latency-host68-own-v4-fast-cdev-qwen-vm
    route=own_driver
    output=$bench/own-v4-fast-cdev-105
    comparison=$bench/own-v4-fast-cdev-vs-official-6.8-vm.json
    module_sha=3c034b32ee1dbcba5c7fbc3bf20821a04fbc5197a2b0599e4baeece4bbb6db88
    ;;
  own-v9-batch)
    work=/mnt/build/driver-latency-host68-own-v9-batch-qwen-vm
    route=own_driver
    output=$bench/own-v9-batch-105
    comparison=$bench/own-v9-batch-vs-official-6.8-vm.json
    module_sha=8e3ff299c67c6f99af6308ff56ab48b9b58d170c9ff90ba68e7cc217a31a2508
    ;;
  own-v9b-batch-pev3)
    work=/mnt/build/driver-latency-host68-own-v9b-batch-pev3-qwen-vm
    route=own_driver
    output=$bench/own-v9b-batch-pev3-105
    comparison=$bench/own-v9b-batch-pev3-vs-official-6.8-vm.json
    module_sha=54819070e677adb36c1da770f1f98d7f5c48b10ca694ca8b0438ccc26c3291b1
    ;;
  own-v9c-active-batch)
    work=/mnt/build/driver-latency-host68-own-v9c-active-batch-cdev-qwen-vm
    route=own_driver
    output=$bench/own-v9c-active-batch-105
    comparison=$bench/own-v9c-active-batch-vs-official-6.8-vm.json
    module_sha=db88c247c34751e31a672af11ecbf8935298bde6685f8dd062bea4454c7400e4
    ;;
  own-v10-inline)
    work=/mnt/build/driver-latency-host68-own-v10-inline-qwen-vm
    route=own_driver
    output=$bench/own-v10-inline-105
    comparison=$bench/own-v10-inline-vs-official-6.8-vm.json
    module_sha=182d8da3ba35929740607153b480286a1cc2aa58d36e725aea5c21d34316dbeb
    ;;
  own-v4b)
    work=/mnt/build/driver-latency-host68-own-v4b-qwen-vm
    route=own_driver
    output=$bench/own-v4b-105
    comparison=$bench/own-v4b-vs-official-6.8-vm.json
    module_sha=abdc5d515e6722fe3fbf76d277c294ed28275a02b36ddd0a3074f0262499657a
    ;;
  own-v7)
    work=/mnt/build/driver-latency-host68-own-v7-qwen-vm
    route=own_driver
    output=$bench/own-v7-105
    comparison=$bench/own-v7-vs-official-6.8-vm.json
    module_sha=a3f899d3487f7693cd125201c5ecb81af0cfb846ae9c3ea24f05daf247d4b679
    ;;
  own-v7a)
    work=/mnt/build/driver-latency-host68-own-v7a-qwen-vm
    route=own_driver
    output=$bench/own-v7a-105
    comparison=$bench/own-v7a-vs-official-6.8-vm.json
    module_sha=120ed68cb9484d1f6b3782a5a49ea941cc3348e31ebb782f6a811356d3da0fe2
    ;;
  own-v7a-cdev)
    work=/mnt/build/driver-latency-host68-own-v7a-cdev-qwen-vm
    route=own_driver
    output=$bench/own-v7a-cdev-105
    comparison=$bench/own-v7a-cdev-vs-official-6.8-vm.json
    module_sha=6abe8185360f371a707c953e4a07c679e6f3d658d8219b714fb10c5209242a0b
    ;;
  *) exit 2 ;;
esac

case $mode in
  capture)
    [[ ! -e $output ]]
    (cd "$work" && sha256sum -c SHA256SUMS >/dev/null)
    [[ $(sha256sum "$work/stage/furiosa_rngd.ko" | cut -d ' ' -f 1) == "$module_sha" ]]
    [[ $(sha256sum "$work/request.json" | cut -d ' ' -f 1) == "$request_sha" ]]
    cmp "$work/request.json" "$reference/request.json"
    grep -q '^CUSTOM_QWEN_HTTP_READY' "$work/serve.log"
    curl --noproxy '*' --fail --silent --show-error --max-time 4 \
      http://127.0.0.1:18097/v1/models >/dev/null
    trap 'touch "$work/trace/stop"' EXIT
    python3 "$tool" capture \
      --url http://127.0.0.1:18097/v1/chat/completions \
      --request "$work/request.json" \
      --native-request "$reference/request.json" \
      --native-response "$reference/responses/official-001.json" \
      --route "$route" --deployment-scope guest_vm \
      --output "$output"
    ;;
  compare)
    [[ $arm != official ]]
    python3 "$tool" compare \
      --own-csv "$output/experiment_rows.csv" \
      --official-csv "$bench/official-105/experiment_rows.csv" \
      --output "$comparison"
    ;;
  *) exit 2 ;;
esac
