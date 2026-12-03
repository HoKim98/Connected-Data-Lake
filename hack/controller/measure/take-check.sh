#!/bin/sh
# Main session: the five test controllers on release $1, the form of
# rebuild-chain-move-687.sh by its hash: a machine stands on $1 when the
# controller it runs carries the SHA-256 of its $1 row (data-pond-ubuntu
# x86_64 and aarch64 and Datas-iMac.local by the name of the running file,
# DataPond-VM and DataPond-ARM by Get-FileHash of the running executable),
# every 60 s until "taken 5 of 5" or $2 seconds.
export TMPDIR=/mnt/build/connected-data-lake/target/conductor/tmp
D=/mnt/build/worktrees/conductor/hack/controller/measure
V="sh $D/vm.sh"
N=/mnt/build/connected-data-lake/target/conductor/out$1/downloads/manifest.json
row() {
	tr '{' '\n' < $N | grep "\"kind\":\"wasm-direct-controller\",\"platform\":\"$1\",\"arch\":\"$2\"" | grep -o '"sha256":"[0-9a-f]*"' | head -n 1 | cut -d'"' -f4
}
e=$(iconv -f utf-8 -t utf-16le < $D/hash.ps1 | base64 -w0)
T=0
while [ $T -le $2 ]; do
	k=0
	l=""
	for M in ubuntu:linux:x86_64 ubuntu-arm64:linux:aarch64 macos:macos:x86_64 windows:windows:x86_64 windows-arm64:windows:aarch64; do
		m=${M%%:*}
		p=${M#*:}
		S=$(row ${p%%:*} ${p#*:})
		case $m in
		windows*) c=$(timeout 90 $V $m "powershell -NoProfile -EncodedCommand $e" 2> /dev/null | tr -d '\r' | tr 'A-F' 'a-f' | grep -c "^$S$") ;;
		*) c=$(timeout 90 $V $m 'ps -axo command=' 2> /dev/null | grep -c "wasm-direct-controller-$S") ;;
		esac
		[ -n "$S" ] && [ "$c" -ge 1 ] && { k=$((k + 1)); l="$l $m"; }
	done
	echo "ROUND $(date -u +%H:%M:%SZ) release $1: taken $k of 5:$l"
	[ $k = 5 ] && { echo "DONE $(date -u +%H:%M:%SZ) taken 5 of 5"; exit 0; }
	sleep 60
	T=$((T + 60))
done
echo "STOP taken $k of 5 within $2 s"
exit 1
