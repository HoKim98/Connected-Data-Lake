#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

# Verbose
set -x

device="0000:ca:00.0"
duration="30"
warmup="10"
epochs="100"

tcp_eth="$(ip route show | grep -P '^default ' | head -n1 | awk '{print $5}')"
tcp_addr="$(ip addr show dev "${tcp_eth}" | grep -Po '^ +inet \K([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n1)"
tcp_port='4420'

function run_fio() {
    basedir="$1"
    ioengine="$2"
    filename="$3"
    for rw in "randread"; do
        for iodepth in 1 2 4 8 16 32 64 128 256 512 1024; do
            sudo "${HOME}/Library/fio/fio" \
                --bs=4k \
                --cpumask=1 \
                --filename="${filename}" \
                --group_reporting \
                --iodepth="${iodepth}" \
                --ioengine="${ioengine}" \
                --name="my-test" \
                --norandommap=1 \
                --nrfiles=1 \
                --numa_mem_policy='bind:0' \
                --numjobs=1 \
                --ramp_time="${warmup}" \
                --runtime="${duration}" \
                --rw="${rw}" \
                --thread=1 \
                --time_based \
                --verify=0 \
                ${@:4} | tee "${basedir}/fio-$(basename "${ioengine}")-${device}-${rw}-${iodepth}.log"
        done
    done
}

function run_spdk_nvme_perf() {
    basedir="$1"
    filename="$2"
    remote="$3"
    for rw in "randread"; do
        for iodepth in 1 2 4 8 16 32 64 128 256 512 1024; do
            sudo "${HOME}/Library/spdk/build/bin/spdk_nvme_perf" \
                --core-mask '0x01' \
                --io-depth "${iodepth}" \
                --io-pattern "${rw}" \
                --io-size '4096' \
                --time "${duration}" \
                --transport "${remote}" \
                --warmup-time "${warmup}" \
                ${@:4} | tee "${basedir}/spdk_nvme_perf-${device}-${rw}-${iodepth}.log"
        done
    done
}

# linux / {nvme, pcie}
function run_benchmark_local() {
    basedir="$1"
    remote="trtype=PCIe traddr=${device} ns=1"

    # linux / pcie / spdk / perf

    sudo "${HOME}/Library/spdk/scripts/setup.sh"
    run_spdk_nvme_perf "${basedir}" "${device}" "${remote}"

    # linux / pcie / spdk / fio

    run_fio "${basedir}" "${HOME}/Library/spdk/build/fio/spdk_nvme" "${remote//:/\\:}" \
        --direct=1

    # linux / pcie / wasm-direct / fio

    export FIO_SRC="${HOME}/Library/fio"
    cargo build --package 'wasm-direct-fio' --quiet --profile 'production'
    "${HOME}/Library/Connected-Data-Lake/hack/nvme/setup.sh" "${device}"
    run_fio "${basedir}" "${HOME}/Library/Connected-Data-Lake/hack/nvme/wasm_direct" "${device}" \
        --direct=1

    # linux / nvme
    "${HOME}/Library/Connected-Data-Lake/hack/nvme/cleanup.sh" "${device}"
    sleep 1

    # linux / nvme / io-uring-cmd / fio

    filename="$(find "/sys/bus/pci/devices/${device}/nvme" -name 'ng[0-9]*n[0-9]*' -type d -exec basename {} \; | head -n1)"
    run_fio "${basedir}" "io_uring_cmd" "/dev/${filename}" \
        --buffered=0 \
        --cmd_type='nvme' \
        --direct=0 \
        --fixedbufs=1 \
        --registerfiles=1 \
        --sqthread_poll=0

    # reset
    filename="$(find "/sys/bus/pci/devices/${device}/nvme" -name 'nvme[0-9]*n[0-9]*' -type d -exec basename {} \; | head -n1)"
    sudo nvme format "/dev/${filename}" --force --ses='1'
}

# linux / nvmet_tcp
function run_benchmark_nvmet_tcp() {
    basedir="$1"

    ## Select a first namespace device
    block="$(find "/sys/bus/pci/devices/${device}/nvme" -name 'nvme[0-9]*n[0-9]*' -type d -exec basename {} \; | head -n1)"
    filename="$(find "/sys/bus/pci/devices/${device}/nvme" -name 'ng[0-9]*n[0-9]*' -type d -exec basename {} \; | head -n1)"
    namespace_id='1'
    port_id='1'

    ## Load `nvmet_tcp` kernel module
    sudo modprobe nvmet
    sudo modprobe nvmet_tcp

    ## Create a new NQN subsystem
    cfs='/sys/kernel/config/nvmet'
    nqn="nqn.2026-04.local.loopback:${device//[:.]/-}"
    subsys_dir="${cfs}/subsystems/${nqn}"
    sudo mkdir -p "${subsys_dir}"

    ## Allow any to connect
    echo 1 | sudo tee "${subsys_dir}/attr_allow_any_host" >/dev/null

    ## Bind the physical namespace
    namespace_dir="${subsys_dir}/namespaces/${namespace_id}"
    sudo mkdir -p "${namespace_dir}"
    echo '0' | sudo tee "${namespace_dir}/enable" >/dev/null
    echo -n "/dev/${block}" | sudo tee "${namespace_dir}/device_path" >/dev/null
    echo '1' | sudo tee "${namespace_dir}/enable" >/dev/null

    ## Create a new TCP port
    port_dir="${cfs}/ports/${port_id}"
    sudo mkdir -p "${port_dir}"
    sudo rm -f "${port_dir}/subsystems/${nqn}"
    echo 'ipv4' | sudo tee "${port_dir}/addr_adrfam" >/dev/null
    echo 'tcp' | sudo tee "${port_dir}/addr_trtype" >/dev/null
    echo "${tcp_addr}" | sudo tee "${port_dir}/addr_traddr" >/dev/null
    echo "${tcp_port}" | sudo tee "${port_dir}/addr_trsvcid" >/dev/null

    ## Bind the TCP port
    sudo ln -sf "${subsys_dir}" "${port_dir}/subsystems/${nqn}"

    ## Connect to the bound NVMe-oF/TCP node
    sudo nvme disconnect --nqn "${nqn}"
    sudo nvme connect --transport 'tcp' --nqn "${nqn}" --traddr "${tcp_addr}" --trsvcid "${tcp_port}"

    tcp_path="$(sudo nvme list --verbose --output-format json 2>/dev/null | jq --raw-output --arg nqn "${nqn}" '
        [ .Devices[]?
            | .Subsystems[]?
            | select(.SubsystemNQN? == $nqn)
            | .Controllers[]?
            | .Paths[]?
            | .Path
        ] | .[0]')"
    tcp_controller_id="$(echo "${tcp_path}" | grep -Po '^nvme\K[0-9]+')"
    tcp_namespace_id="$(echo "${tcp_path}" | grep -Po '^nvme[0-9]+c[0-9]+n\K[0-9]+$')"
    tcp_filename="ng${tcp_controller_id}n${tcp_namespace_id}"
    tcp_remote="trtype=TCP adrfam=IPv4 traddr=${tcp_addr} trsvcid=${tcp_port} ns=${tcp_namespace_id}"

    # linux / nvmet_tcp / spdk / perf

    run_spdk_nvme_perf "${basedir}" "${device}" "${tcp_remote}"

    # linux / nvmet_tcp / spdk / fio

    run_fio "${basedir}" "${HOME}/Library/spdk/build/fio/spdk_nvme" "${tcp_remote//:/\\:}" \
        --direct=1

    # linux / nvmet_tcp / io-uring-cmd / fio

    run_fio "${basedir}" "io_uring_cmd" "/dev/${tcp_filename}" \
        --buffered=0 \
        --cmd_type='nvme' \
        --direct=0 \
        --fixedbufs=1 \
        --registerfiles=1 \
        --sqthread_poll=0

    ## Disconnect the bound NVMe-oF/TCP node
    sudo nvme disconnect --nqn "${nqn}"

    ## Unload `nvmet_tcp` kernel module
    echo '0' | sudo tee "${namespace_dir}/enable" >/dev/null
    sudo rm -f ${cfs}/ports/*/subsystems/${nqn}
    sudo rmdir "${port_dir}"
    sudo rmdir "${namespace_dir}"
    sudo rmdir "${cfs}/subsystems/${nqn}"
    sudo rmmod nvmet_tcp
    sudo rmmod nvmet
}

# linux / nvmet_rdma
function run_benchmark_nvmet_rdma() {
    basedir="$1"

    ## Select a first namespace device
    block="$(find "/sys/bus/pci/devices/${device}/nvme" -name 'nvme[0-9]*n[0-9]*' -type d -exec basename {} \; | head -n1)"
    filename="$(find "/sys/bus/pci/devices/${device}/nvme" -name 'ng[0-9]*n[0-9]*' -type d -exec basename {} \; | head -n1)"
    namespace_id='1'
    port_id='2'

    ## Load `nvmet_rdma` kernel module
    sudo modprobe nvme_rdma
    sudo modprobe nvmet
    sudo modprobe nvmet_rdma

    ## Create a new NQN subsystem
    cfs='/sys/kernel/config/nvmet'
    nqn="nqn.2026-04.local.loopback:${device//[:.]/-}"
    subsys_dir="${cfs}/subsystems/${nqn}"
    sudo mkdir -p "${subsys_dir}"

    ## Allow any to connect
    echo 1 | sudo tee "${subsys_dir}/attr_allow_any_host" >/dev/null

    ## Bind the physical namespace
    namespace_dir="${subsys_dir}/namespaces/${namespace_id}"
    sudo mkdir -p "${namespace_dir}"
    echo '0' | sudo tee "${namespace_dir}/enable" >/dev/null
    echo -n "/dev/${block}" | sudo tee "${namespace_dir}/device_path" >/dev/null
    echo '1' | sudo tee "${namespace_dir}/enable" >/dev/null

    ## Create a new RDMA port
    port_dir="${cfs}/ports/${port_id}"
    sudo mkdir -p "${port_dir}"
    sudo rm -f "${port_dir}/subsystems/${nqn}"
    echo 'ipv4' | sudo tee "${port_dir}/addr_adrfam" >/dev/null
    echo 'rdma' | sudo tee "${port_dir}/addr_trtype" >/dev/null
    echo "${tcp_addr}" | sudo tee "${port_dir}/addr_traddr" >/dev/null
    echo "${tcp_port}" | sudo tee "${port_dir}/addr_trsvcid" >/dev/null

    ## Bind the RDMA port
    sudo ln -sf "${subsys_dir}" "${port_dir}/subsystems/${nqn}"

    ## Connect to the bound NVMe-oF/RDMA node
    sudo nvme disconnect --nqn "${nqn}"
    sudo nvme connect --transport 'rdma' --nqn "${nqn}" --traddr "${tcp_addr}" --trsvcid "${tcp_port}"

    rdma_path="$(sudo nvme list --verbose --output-format json 2>/dev/null | jq --raw-output --arg nqn "${nqn}" '
        [ .Devices[]?
            | .Subsystems[]?
            | select(.SubsystemNQN? == $nqn)
            | .Controllers[]?
            | .Paths[]?
            | .Path
        ] | .[0]')"
    rdma_controller_id="$(echo "${rdma_path}" | grep -Po '^nvme\K[0-9]+')"
    rdma_namespace_id="$(echo "${rdma_path}" | grep -Po '^nvme[0-9]+c[0-9]+n\K[0-9]+$')"
    rdma_filename="ng${rdma_controller_id}n${rdma_namespace_id}"
    rdma_remote="trtype=RDMA adrfam=IPv4 traddr=${tcp_addr} trsvcid=${tcp_port} ns=${rdma_namespace_id}"

    # linux / nvmet_rdma / spdk / perf

    run_spdk_nvme_perf "${basedir}" "${device}" "${rdma_remote}"

    # linux / nvmet_rdma / spdk / fio

    run_fio "${basedir}" "${HOME}/Library/spdk/build/fio/spdk_nvme" "${rdma_remote//:/\\:}" \
        --direct=1

    # linux / nvmet_rdma / io-uring-cmd / fio

    run_fio "${basedir}" "io_uring_cmd" "/dev/${rdma_filename}" \
        --buffered=0 \
        --cmd_type='nvme' \
        --direct=0 \
        --fixedbufs=1 \
        --registerfiles=1 \
        --sqthread_poll=0

    ## Disconnect the bound NVMe-oF/RDMA node
    sudo nvme disconnect --nqn "${nqn}"

    ## Unload `nvmet_rdma` kernel module
    echo '0' | sudo tee "${namespace_dir}/enable" >/dev/null
    sudo rm -f ${cfs}/ports/*/subsystems/${nqn}
    sudo rmdir "${port_dir}"
    sudo rmdir "${namespace_dir}"
    sudo rmdir "${cfs}/subsystems/${nqn}"
    sudo rmmod nvmet_rdma
    sudo rmmod nvmet
}

# Execute
for epoch in $(seq 0 "$(( $epochs - 1 ))"); do
    # Create an output directory
    timestamp="$(date --utc --rfc-3339=seconds | sed 's/ /-/')"
    echo "* Step: ${epoch}"

    # linux / {nvme, pcie}
    base_dir="./benchmark/nvme-pci/${timestamp}"
    mkdir -p "${base_dir}"
    run_benchmark_local "${base_dir}"
done

# Execute
for epoch in $(seq 0 "$(( $epochs - 1 ))"); do
    # Create an output directory
    timestamp="$(date --utc --rfc-3339=seconds | sed 's/ /-/')"
    echo "* Step: ${epoch}"

    # linux / nvmet_tcp
    base_dir="./benchmark/nvme-tcp/${timestamp}"
    mkdir -p "${base_dir}"
    run_benchmark_nvmet_tcp "${base_dir}"
done

# Execute
for epoch in $(seq 0 "$(( $epochs - 1 ))"); do
    # Create an output directory
    timestamp="$(date --utc --rfc-3339=seconds | sed 's/ /-/')"
    echo "* Step: ${epoch}"

    # linux / nvmet_rdma
    base_dir="./benchmark/nvme-rdma/${timestamp}"
    mkdir -p "${base_dir}"
    run_benchmark_nvmet_rdma "${base_dir}"
done
