#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

# Verbose
set -x

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

device="${1:?usage: $0 <NVMe PCI address>}"
duration="30"
warmup="10"
epochs="100"
iodepths=(1 2 4 8 16 32 64 128 256 512 1024)
rws=('randread')

tcp_eth="$(ip route show | grep -P '^default ' | head -n1 | awk '{print $5}')"
tcp_addr="$(ip addr show dev "${tcp_eth}" | grep -Po '^ +inet \K([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n1)"
tcp_port='4420'

cfs='/sys/kernel/config/nvmet'
nqn="nqn.2026-04.local.loopback:${device//[:.]/-}"

# Prints the first node of the device whose name matches the given pattern.
function device_node() {
    find "/sys/bus/pci/devices/${device}/nvme" -name "$1" -type d -exec basename {} \; | head -n1
}

function run_fio() {
    local basedir="$1"
    local ioengine="$2"
    local filename="$3"
    for rw in "${rws[@]}"; do
        for iodepth in "${iodepths[@]}"; do
            sudo "${HOME}/Library/fio/fio" \
                --bs=4k \
                --cpumask=1 \
                --filename="${filename}" \
                --group_reporting \
                --iodepth="${iodepth}" \
                --ioengine="${ioengine}" \
                --name="${rw}" \
                --norandommap=1 \
                --nrfiles=1 \
                --numa_mem_policy='bind:0' \
                --numjobs=1 \
                --ramp_time="${warmup}" \
                --runtime="${duration}" \
                --rw="${rw}" \
                --thread=1 \
                --time_based \
                "${@:4}" | tee "${basedir}/fio-$(basename "${ioengine}")-${device}-${rw}-${iodepth}.log"
        done
    done
}

# Runs fio through io_uring passthrough commands on a generic NVMe node.
function run_fio_uring_cmd() {
    run_fio "$1" 'io_uring_cmd' "/dev/$2" \
        --buffered=0 \
        --cmd_type='nvme' \
        --direct=0 \
        --fixedbufs=1 \
        --registerfiles=1 \
        --sqthread_poll=0
}

function run_spdk_nvme_perf() {
    local basedir="$1"
    local remote="$2"
    for rw in "${rws[@]}"; do
        for iodepth in "${iodepths[@]}"; do
            sudo "${HOME}/Library/spdk/build/bin/spdk_nvme_perf" \
                --core-mask '0x01' \
                --io-depth "${iodepth}" \
                --io-pattern "${rw}" \
                --io-size '4096' \
                --time "${duration}" \
                --transport "${remote}" \
                --warmup-time "${warmup}" \
                "${@:3}" | tee "${basedir}/spdk_nvme_perf-${device}-${rw}-${iodepth}.log"
        done
    done
}

# linux / {nvme, pcie}
function run_benchmark_local() {
    local basedir="$1"
    local remote="trtype=PCIe traddr=${device} ns=1"

    # linux / pcie / spdk / perf

    sudo "${HOME}/Library/spdk/scripts/setup.sh"
    run_spdk_nvme_perf "${basedir}" "${remote}"

    # linux / pcie / spdk / fio

    run_fio "${basedir}" "${HOME}/Library/spdk/build/fio/spdk_nvme" "${remote//:/\\:}" \
        --direct=1

    # linux / pcie / wasm-direct / fio

    export FIO_SRC="${HOME}/Library/fio"
    cargo build --package 'wasm-direct-fio' --quiet --profile 'production'
    "${root}/hack/nvme/setup.sh" "${device}"
    run_fio "${basedir}" "${root}/hack/nvme/wasm_direct" "${device}" \
        --direct=1

    # linux / nvme
    "${root}/hack/nvme/cleanup.sh" "${device}"
    sleep 1

    # linux / nvme / io-uring-cmd / fio

    run_fio_uring_cmd "${basedir}" "$(device_node 'ng[0-9]*n[0-9]*')"

    # reset
    sudo nvme format "/dev/$(device_node 'nvme[0-9]*n[0-9]*')" --force --ses='1'
}

# linux / nvmet_{tcp, rdma}
#
# Exports the first namespace of the device through an NVMe-oF target on the
# given transport (`tcp` or `rdma`) and port, connects to it over the default
# route address, and runs every initiator on the connected node.
function run_benchmark_nvmet() {
    local transport="$1"
    local port_id="$2"
    local basedir="$3"
    local namespace_id='1'

    ## Load `nvmet_${transport}` kernel module through polylogy
    local modules=()
    if [ "${transport}" == 'rdma' ]; then
        modules+=('nvme_rdma')
    fi
    modules+=('nvmet' "nvmet_${transport}")
    local module loads=()
    for module in "${modules[@]}"; do
        loads+=("{\"op\":\"modprobe\",\"module\":\"${module}\",\"params\":[]}")
    done
    "${root}/hack/nvme/control.sh" "${loads[@]}"

    ## Create a new NQN subsystem
    local subsys_dir="${cfs}/subsystems/${nqn}"
    sudo mkdir -p "${subsys_dir}"

    ## Allow any to connect
    echo 1 | sudo tee "${subsys_dir}/attr_allow_any_host" >/dev/null

    ## Bind the physical namespace
    local namespace_dir="${subsys_dir}/namespaces/${namespace_id}"
    sudo mkdir -p "${namespace_dir}"
    echo '0' | sudo tee "${namespace_dir}/enable" >/dev/null
    echo -n "/dev/$(device_node 'nvme[0-9]*n[0-9]*')" | sudo tee "${namespace_dir}/device_path" >/dev/null
    echo '1' | sudo tee "${namespace_dir}/enable" >/dev/null

    ## Create a new port
    local port_dir="${cfs}/ports/${port_id}"
    sudo mkdir -p "${port_dir}"
    sudo rm -f "${port_dir}/subsystems/${nqn}"
    echo 'ipv4' | sudo tee "${port_dir}/addr_adrfam" >/dev/null
    echo "${transport}" | sudo tee "${port_dir}/addr_trtype" >/dev/null
    echo "${tcp_addr}" | sudo tee "${port_dir}/addr_traddr" >/dev/null
    echo "${tcp_port}" | sudo tee "${port_dir}/addr_trsvcid" >/dev/null

    ## Bind the port
    sudo ln -sf "${subsys_dir}" "${port_dir}/subsystems/${nqn}"

    ## Connect to the bound NVMe-oF node
    sudo nvme disconnect --nqn "${nqn}"
    sudo nvme connect --transport "${transport}" --nqn "${nqn}" --traddr "${tcp_addr}" --trsvcid "${tcp_port}"

    local path controller_id remote_namespace_id remote
    path="$(sudo nvme list --verbose --output-format json 2>/dev/null | jq --raw-output --arg nqn "${nqn}" '
        [ .Devices[]?
            | .Subsystems[]?
            | select(.SubsystemNQN? == $nqn)
            | .Controllers[]?
            | .Paths[]?
            | .Path
        ] | .[0]')"
    controller_id="$(echo "${path}" | grep -Po '^nvme\K[0-9]+')"
    remote_namespace_id="$(echo "${path}" | grep -Po '^nvme[0-9]+c[0-9]+n\K[0-9]+$')"
    remote="trtype=${transport^^} adrfam=IPv4 traddr=${tcp_addr} trsvcid=${tcp_port} ns=${remote_namespace_id}"

    # linux / nvmet_${transport} / spdk / perf

    run_spdk_nvme_perf "${basedir}" "${remote}"

    # linux / nvmet_${transport} / spdk / fio

    run_fio "${basedir}" "${HOME}/Library/spdk/build/fio/spdk_nvme" "${remote//:/\\:}" \
        --direct=1

    # linux / nvmet_${transport} / io-uring-cmd / fio

    run_fio_uring_cmd "${basedir}" "ng${controller_id}n${remote_namespace_id}"

    ## Disconnect the bound NVMe-oF node
    sudo nvme disconnect --nqn "${nqn}"

    ## Unload `nvmet_${transport}` kernel module
    echo '0' | sudo tee "${namespace_dir}/enable" >/dev/null
    sudo rm -f ${cfs}/ports/*/subsystems/${nqn}
    sudo rmdir "${port_dir}"
    sudo rmdir "${namespace_dir}"
    sudo rmdir "${subsys_dir}"
    "${root}/hack/nvme/control.sh" \
        "{\"op\":\"rmmod\",\"module\":\"nvmet_${transport}\"}" \
        '{"op":"rmmod","module":"nvmet"}'
}

# Runs every epoch of one benchmark, each into an output directory of its own
# under `./benchmark/<kind>`.
function run_epochs() {
    local kind="$1"
    shift
    for epoch in $(seq 0 "$((epochs - 1))"); do
        # Create an output directory
        local timestamp base_dir
        timestamp="$(date --utc --rfc-3339=seconds | sed 's/ /-/')"
        echo "* Step: ${epoch}"

        base_dir="./benchmark/${kind}/${timestamp}"
        mkdir -p "${base_dir}"
        "$@" "${base_dir}"
    done
}

# Execute
run_epochs 'nvme-pci' run_benchmark_local
run_epochs 'nvme-tcp' run_benchmark_nvmet 'tcp' '1'
run_epochs 'nvme-rdma' run_benchmark_nvmet 'rdma' '2'
