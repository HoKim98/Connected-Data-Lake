#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# One exclusive RNGD VFIO/KVM trial. Run as root on the isolated VM host.
# Usage: vfio-vm-once.sh BDF IOMMU_GROUP HOST_NPU_ID RUNNER_SHA MODULE_SHA PROBE_SHA
set -Eeuo pipefail

if test "$#" -ne 6; then
    printf 'usage: %s BDF IOMMU_GROUP HOST_NPU_ID RUNNER_SHA MODULE_SHA PROBE_SHA\n' "$0" >&2
    exit 2
fi
bdf=$1
group=$2
host_npu=$3
runner_sha=$4
module_sha=$5
probe_sha=$6
work=${RNGD_DRIVER_WORK:-/tmp/furiosa-rngd-driver-agent-vm}
device=/sys/bus/pci/devices/$bdf
original=/sys/bus/pci/drivers/furiosa_rngd
vfio=/sys/bus/pci/drivers/vfio-pci

[[ $bdf =~ ^0000:[[:xdigit:]]{2}:[[:xdigit:]]{2}\.[0-7]$ ]]
[[ $group =~ ^[0-9]+$ ]]
[[ $host_npu =~ ^[0-9]+$ ]]
for sha in "$runner_sha" "$module_sha" "$probe_sha"; do
    [[ $sha =~ ^[[:xdigit:]]{64}$ ]]
done
[[ ${RNGD_DRIVER_MARKER:-0} == 0 || ${RNGD_DRIVER_MARKER:-0} == 1 ]]
[[ ${RNGD_DRIVER_BANDWIDTH:-0} == 0 || ${RNGD_DRIVER_BANDWIDTH:-0} == 1 ]]
[[ ${RNGD_DRIVER_RECOVER:-0} == 0 || ${RNGD_DRIVER_RECOVER:-0} == 1 ]]

exec 9>"/run/lock/polytime-rngd-${bdf:5:2}-vm.lock"
flock -n 9
test "$(readlink -f "$device/driver")" = "$original"
test "$(cat "$device/driver_override")" = '(null)'
test "$(cat "/sys/class/rngd_mgmt/rngd!npu${host_npu}mgmt/busname")" = "$bdf"
test -L "/sys/kernel/iommu_groups/$group/devices/$bdf"
test "$(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l)" -eq 1
test "$(sha256sum "$work/runner" | cut -d' ' -f1)" = "$runner_sha"
test "$(sha256sum "$work/work/module/furiosa_rngd.ko" | cut -d' ' -f1)" = "$module_sha"
test "$(sha256sum "$work/rngd-vm-probe" | cut -d' ' -f1)" = "$probe_sha"
if fuser "/dev/rngd/npu$host_npu"* >/dev/null 2>&1; then
    printf 'RNGD function %s has active users\n' "$bdf" >&2
    exit 1
fi
if test -e "/dev/vfio/$group" && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
    printf 'VFIO group %s has active users\n' "$group" >&2
    exit 1
fi

marker_args=()
memory_args=()
bandwidth_args=()
recover_args=()
if test "${RNGD_DRIVER_MARKER:-0}" = 1; then
    marker=$work/marker
    test "$(sha256sum "$marker/wasm-direct" | cut -d' ' -f1)" = a4c1ff19232eb39aedd64f51918daecfcad36b26cff1db649ab0e3ddcb51b665
    test "$(sha256sum "$marker/marker.poly" | cut -d' ' -f1)" = 121a4282932ccb33730b8c98331ff643f2dd546be3e4878eab9cff44a7227629
    test "$(sha256sum "$marker/guest-memory.bin" | cut -d' ' -f1)" = 9feb591be85d322f73b68fff47ea0021e143b1c20deb663bb61966acf0aedab6
    test "$(sha256sum "$marker/expected-fp32.bin" | cut -d' ' -f1)" = 8210c71fc4b849c56a87696955bc9c3c18c5948c39d06448448ad8fce9a9c5cb
    test "$(sha256sum "$marker/furiosa-opt-bootloader.signed" | cut -d' ' -f1)" = b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543
    test "$(sha256sum "$marker/furiosa-opt-firmware.bin" | cut -d' ' -f1)" = f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486
    # The single-quoted commands expand only inside the Linux guest.
    # shellcheck disable=SC2016
    marker_args=(
        --guest-file "$marker/wasm-direct:/usr/bin/wasm-direct"
        --guest-file "$marker/marker.poly:/opt/marker/marker.poly"
        --guest-file "$marker/guest-memory.bin:/opt/marker/guest-memory.bin"
        --guest-file "$marker/expected-fp32.bin:/opt/marker/expected-fp32.bin"
        --guest-file "$marker/furiosa-opt-bootloader.signed:/opt/marker/bootloader.signed"
        --guest-file "$marker/furiosa-opt-firmware.bin:/opt/marker/firmware.bin"
        --guest-command 'set +e; /usr/bin/strace -ff -i -e trace=execve,openat,ioctl,io_uring_setup,io_uring_enter,mmap -o /tmp/driver-marker.trace /usr/bin/wasm-direct run --machine rngd --machine-record 7810 --machine-npu-chip 0 --machine-register r0=0 --machine-register r1=64 --machine-register r2=256 --machine-npu-guest-weights 256 --machine-memory /opt/marker/guest-memory.bin --machine-memory-output /tmp/marker-output.bin --machine-npu-bootloader /opt/marker/bootloader.signed --machine-npu-firmware /opt/marker/firmware.bin /opt/marker/marker.poly; code=$?; if test "$code" -ne 0; then for trace in /tmp/driver-marker.trace.*; do tail -80 "$trace"; done; fi; exit "$code"'
        --guest-command '/bin/busybox dd if=/tmp/marker-output.bin bs=1 skip=64 count=32 2>/dev/null | /bin/busybox cmp - /opt/marker/expected-fp32.bin && printf "CUSTOM_DRIVER_MARKER_EXACT=1\n"'
    )
    memory_args=(--guest-memory-mib 8192)
fi
if test "${RNGD_DRIVER_RECOVER:-0}" = 1; then
    recover_args=(
        --guest-command '/bin/rngd-vm-probe --retire'
    )
    memory_args=(--guest-memory-mib 8192)
fi
if test "${RNGD_DRIVER_BANDWIDTH:-0}" = 1; then
    [[ ${RNGD_DRIVER_BANDWIDTH_SHA:-} =~ ^[[:xdigit:]]{64}$ ]]
    test "$(sha256sum "$work/rngd-vm-bandwidth" | cut -d' ' -f1)" = "$RNGD_DRIVER_BANDWIDTH_SHA"
    bandwidth_args=(
        --guest-file "$work/rngd-vm-bandwidth:/bin/rngd-vm-bandwidth"
        --guest-command '/bin/rngd-vm-bandwidth'
    )
    if test "${RNGD_DRIVER_MARKER:-0}" = 0; then
        memory_args=(--guest-memory-mib 2048)
    fi
fi

restore() {
    status=$?
    trap - EXIT INT TERM
    set +e
    if test -n "${vm_pid:-}" && kill -0 "$vm_pid" 2>/dev/null; then
        kill -TERM "$vm_pid"
        wait "$vm_pid"
    fi
    # A runner may have spawned QEMU before it received TERM. Keep the
    # function assigned to VFIO while any VM still owns its IOMMU group.
    for _ in {1..50}; do
        if ! test -e "/dev/vfio/$group" || ! fuser "/dev/vfio/$group" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    if test -e "/dev/vfio/$group" && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
        printf 'HOST_VFIO_GROUP_BUSY %s %s\n' "$bdf" "$group" >&2
        exit 1
    fi
    # PCI hotplug may briefly remove the sysfs object when QEMU exits.
    for _ in {1..20}; do
        test -d "$device" && break
        sleep 0.1
    done
    if test -d "$device"; then
        if test -L "$device/driver" && test "$(readlink -f "$device/driver")" = "$vfio"; then
            printf '%s' "$bdf" >"$vfio/unbind"
        fi
        printf '\n' >"$device/driver_override"
        if ! test -L "$device/driver"; then
            printf '%s' "$bdf" >"$original/bind"
        fi
    fi
    if test "$(readlink -f "$device/driver")" = "$original"; then
        printf 'HOST_DRIVER_RESTORED %s\n' "$bdf"
    else
        printf 'HOST_DRIVER_RESTORE_FAILED %s\n' "$bdf" >&2
        status=1
    fi
    exit "$status"
}
trap restore EXIT INT TERM

modprobe vfio-pci
printf 'vfio-pci' >"$device/driver_override"
printf '%s' "$bdf" >"$original/unbind"
printf '%s' "$bdf" >"$vfio/bind"
test "$(readlink -f "$device/driver")" = "$vfio"
test -e "/dev/vfio/$group"

# The single-quoted expressions expand in the guest shell.
# shellcheck disable=SC2016
timeout --signal=TERM --kill-after=5 230 \
    "$work/runner" \
    --work-dir "$work/work" \
    --kernel-image "$work/vmlinuz-7.0.0-30-generic" \
    --module-sha256 "$module_sha" \
    --vfio-pci "$bdf" \
    --timeout 180 \
    --command-timeout 90 \
    "${memory_args[@]}" \
    --guest-file /usr/bin/furiosa-smi \
    --guest-file /usr/bin/strace \
    --guest-file "$work/rngd-vm-probe:/bin/rngd-vm-probe" \
    --guest-command 'n=0; for d in /sys/bus/pci/drivers/furiosa_rngd/????:??:??.?; do if test -L "$d"; then test "$(cat "$d/vendor")" = 0x1ed2 && test "$(cat "$d/device")" = 0x0001 || exit 11; n=$((n+1)); fi; done; test "$n" -eq 1' \
    --guest-command 'test -c /dev/rngd/npu0mgmt && test -r /sys/class/rngd_mgmt/rngd\!npu0mgmt/dev && printf "MGMT_DEVT=" && cat /sys/class/rngd_mgmt/rngd\!npu0mgmt/dev' \
    --guest-command '/bin/rngd-vm-probe' \
    --guest-command 'mkdir -p /tmp; /usr/bin/furiosa-smi info > /tmp/smi-info 2>&1; cat /tmp/smi-info; grep -q "| rngd" /tmp/smi-info' \
    --guest-command 'mkdir -p /tmp; /usr/bin/furiosa-smi info --format full > /tmp/smi-full 2>&1; cat /tmp/smi-full; grep -q "| rngd" /tmp/smi-full' \
    --guest-command 'p=; for d in /sys/class/hwmon/hwmon*; do if test -r "$d/name" && test "$(cat "$d/name")" = rngd0; then p=$(cat "$d/power1_average"); break; fi; done; test -n "$p" && test "$p" -ge 1000000 && test "$p" -le 1000000000 && printf "HWMON_POWER_UW=%s\n" "$p"' \
    --guest-command '/usr/bin/furiosa-smi ps' \
    --guest-command 'mkdir -p /tmp; /usr/bin/strace -ff -yy -e trace=openat,readlink,read -o /tmp/smi.trace /usr/bin/furiosa-smi info > /tmp/smi.trace.out 2>&1; grep -E "rngd_mgmt|busname|pci/devices|npu0mgmt" /tmp/smi.trace.* | tail -100; cat /tmp/smi.trace.out' \
    "${marker_args[@]}" \
    "${bandwidth_args[@]}" \
    "${recover_args[@]}" \
    --guest-command '/bin/rngd-vm-probe --diagnose' \
    vm &
vm_pid=$!
wait "$vm_pid"
vm_pid=
