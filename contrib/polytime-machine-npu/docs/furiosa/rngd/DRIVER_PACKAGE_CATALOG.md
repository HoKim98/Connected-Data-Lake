# Public driver package catalog

Read on2026-09-28 from the official APT repository.
[Noble catalog](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/dists/noble/main/binary-all/Packages) and [Jammy catalog](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/dists/jammy/main/binary-all/Packages) both list latest `furiosa-driver-rngd` release2026.3.1.
[Noble Release](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/dists/noble/Release) records2026-07-27 08:09:06UTC, suite noble, component main, architectures all/amd64/arm64.
The current NPU-host `apt-cache policy furiosa-driver-rngd` reports installed/candidate2026.3.1.
Source-list entry: `deb [arch=amd64] http://asia-northeast3-apt.pkg.dev/projects/furiosa-ai noble main`.

Direct package: [2026.3.1 all.deb](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/pool/noble/furiosa-driver-rngd_2026.3.1_all_cbf665e6b1dd248332862d1600d4f581.deb),110646B.
Local package: `/mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/furiosa-driver-rngd_2026.3.1_all.deb`.
Extract with `dpkg-deb -x <package> /mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/root`.
The extracted root supplies `usr/src/furiosa-driver-rngd-2026.3.1/` and its DKMS configuration.
Build: `make -C /usr/src/linux-headers-7.0.0-30-generic M=/mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/root/usr/src/furiosa-driver-rngd-2026.3.1/src KERNEL_VERSION=7.0.0-30-generic -j16 modules`.
Build exit0 produced module7956296B with vermagic `7.0.0-30-generic SMP preempt mod_unload modversions`.
Its srcversion is `9A99A27489A10389692A9F7`, shared by the prepared original7 module.
Prepared NPU-host original module: `/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko`.
The package source retains its original DMA polling, MSI and completion code.

[SDK2026.4 release components](https://developer.furiosa.ai/v2026.4.0/en/whatsnew/release-2026.4.0.html#released-components) list the Python2026.4 packages.
The current public APT catalog anchors driver selection at2026.3.1.
Root owns same-VM serving comparisons and serializes the PCI handoff.
