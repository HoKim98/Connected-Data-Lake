#!/usr/bin/env bash
# Start the shipped relay guest and gateway inside vpn-nat.sh's network
# namespace. nginx supplies TLS and a single member for shard discovery.
set -euo pipefail
suite=$1
member_ip=$2
name=$3
gateway_port=$4
api_port=$((gateway_port + 2))
tls_port=443
tools=${CONTROLLER_NAT_RELAY_TOOLS:?}
[[ $tools = /* && -x $tools/runtime/bin/wasm-direct && -x $tools/usr/sbin/nginx ]]
mkdir -p "$suite"/{relay-config,kube-credentials,records,elections,aot,nginx/temp,nginx/www,tool-bin}
cd "$suite"
uid=$(cat /proc/sys/kernel/random/uuid)
set_uid=$(cat /proc/sys/kernel/random/uuid)
test_name=$(basename "$suite" | tr '[:upper:].' '[:lower:]-')
subject_names="DNS:$name,IP:$member_ip"
if [[ -n ${CONTROLLER_NAT_UPDATE_HOST:-} ]]; then
    subject_names+=",DNS:$CONTROLLER_NAT_UPDATE_HOST"
fi
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -subj "/CN=$name" \
    -addext "subjectAltName=$subject_names" -keyout relay.key -out relay.crt >openssl.log 2>&1
cp relay.crt kube-credentials/ca.crt
printf '%s' "$uid" >kube-credentials/token
printf "%s" "$uid" >pod-uid
printf '%s' "$test_name" >kube-credentials/namespace
printf '%s\n' "$test_name" >hostname
printf '%s %s\n%s %s\n' 127.0.0.1 localhost "$member_ip" "$test_name" >relay-hosts
awk -v ip="$member_ip" -v name="$name" -v api="$api_port" -v wd="$suite" -v localtest="$test_name" '
  /^--/ { k=$0; print; next }
  k=="--shard-storage" {$0=wd "/records"}
  k=="--raft-storage" {$0=wd "/elections"}
  k=="--shard-replicas" {$0="1"}
  k=="--shard-service" {$0=localtest}
  k=="--shard-discovery" || k=="--raft-discovery" {$0=localtest}
  k=="--shard-gateway" {$0=localtest}
  k=="--shard-host" {$0=name}
  {print}
  END {print "--shard-api\nhttps://" ip ":" api "\n--shard-credentials\n" wd "/kube-credentials"}
' "$tools/args" >relay-config/args
printf -- "--shard-identity\n%s/pod-uid\n" "$suite" >>relay-config/args
peer_port=$(awk 'found {print;exit} /^--shard-peer-port$/ {found=1}' relay-config/args)
jq -n --arg ip "$member_ip" --arg uid "$uid" --argjson p "$peer_port" \
  '{items:[{ports:[{name:"peers",port:$p}],endpoints:[{addresses:[$ip],targetRef:{uid:$uid}}]}]}' >nginx/www/endpoints.json
jq -n --arg ip "$member_ip" --arg uid "$uid" --arg owner "$set_uid" --arg n "$test_name" \
  '{items:[{metadata:{uid:$uid,name:$n,labels:{"wasm-direct.io/shared-state":"true"},ownerReferences:[{controller:true,kind:"ReplicaSet",uid:$owner}]},spec:{nodeName:$n},status:{phase:"Running",podIP:$ip}}]}' >nginx/www/pods.json
jq -n --arg uid "$set_uid" --arg n "$test_name" \
  '{items:[{metadata:{uid:$uid,annotations:{"deployment.kubernetes.io/revision":"1"},ownerReferences:[{controller:true,kind:"Deployment",name:$n}]}}]}' >nginx/www/replicasets.json
printf '{}\n' >nginx/www/default.json
cat >nginx.conf <<CONF
user root root;
pid $suite/nginx/pid;
error_log $suite/nginx/error.log;
daemon off;
master_process off;
events {}
http {
    log_format relay_case '\$uri \$status';
    access_log $suite/nginx/access.log relay_case;
    client_body_temp_path $suite/nginx/temp;
    proxy_temp_path $suite/nginx/temp;
    fastcgi_temp_path $suite/nginx/temp;
    uwsgi_temp_path $suite/nginx/temp;
    scgi_temp_path $suite/nginx/temp;
    server {
        listen $member_ip:$api_port ssl;
        ssl_certificate $suite/relay.crt;
        ssl_certificate_key $suite/relay.key;
        root $suite/nginx/www;
        location ~ /endpointslices\$ { try_files /endpoints.json =404; }
        location ~ /pods\$ { try_files /pods.json =404; }
        location ~ /replicasets\$ { try_files /replicasets.json =404; }
        location / { try_files /default.json =404; }
    }
    server {
        listen $member_ip:$tls_port ssl;
        ssl_certificate $suite/relay.crt;
        ssl_certificate_key $suite/relay.key;
        location ^~ /downloads/ {
            root $suite;
            if (-f $suite/slow\$uri) { set \$limit_rate 1; }
            try_files \$uri =404;
        }
        location / {
            if (-f $suite/faults\$uri) { return 404; }
            proxy_pass http://127.0.0.1:$gateway_port;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \$http_connection;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_read_timeout 600s;
            proxy_buffering off;
        }
    }
}
CONF
"$tools/usr/sbin/nginx" -c "$suite/nginx.conf" >nginx.log 2>&1 &
nginx_pid=$!
cleanup() {
    kill -KILL "$nginx_pid" "${gateway_pid:-}" 2>/dev/null || true
    wait "$nginx_pid" "${gateway_pid:-}" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 143' TERM
mkdir -p "$suite/tool-root"
ln -s "$(command -v gcc)" tool-bin/cc
unshare --mount bash -ec '
    mount --bind "$1" "$PWD/tool-root"
    mount -t tmpfs tmpfs /etc
    mount -t tmpfs tmpfs /tmp
    mkdir /etc/wasm-direct-relay
    touch /etc/hostname /etc/hosts
    mount --bind "$PWD/relay-config" /etc/wasm-direct-relay
    mount --bind "$PWD/hostname" /etc/hostname
    mount --bind "$PWD/relay-hosts" /etc/hosts
    export PATH="$PWD/tool-bin:$PATH"
    exec "$PWD/tool-root/runtime/bin/wasm-direct" gateway --polytime-startup service::owner \
        --polytime-aot-directory "$PWD/aot" --polytime-linker "$(command -v gcc)" \
        --addr "127.0.0.1:$2" --watcher-dir "$PWD/tool-root/modules" --max-local-threads 8 --log-level info
' bash "$tools" "$gateway_port" >gateway.log 2>&1 &
gateway_pid=$!
wait -n "$gateway_pid" "$nginx_pid"
