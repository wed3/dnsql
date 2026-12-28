#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PORT=55353
SERVER_CPU=0
CLIENT_CPU=1
TMP=$(mktemp -d)
PID=""

stop_server() {
    if [[ -n "$PID" ]]; then
        kill "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
        PID=""
    fi
}

cleanup() {
    stop_server
    rm -rf "$TMP"
}

trap cleanup EXIT

echo "example.test A" > "$TMP/queries.txt"

cat > "$TMP/zone" <<'EOF'
$ORIGIN example.test.
$TTL 300
@  IN SOA ns.example.test. hostmaster.example.test. (
    1 3600 600 86400 300
)
@  IN NS ns.example.test.
@  IN A 192.0.2.42
ns IN A 192.0.2.53
EOF

cat > "$TMP/named.conf" <<EOF
options {
    directory "$TMP";
    listen-on port $PORT { 127.0.0.1; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
    minimal-responses yes;
    pid-file "$TMP/named.pid";
    session-keyfile "$TMP/session.key";
    notify no;
};
controls {};
zone "example.test" {
    type master;
    file "$TMP/zone";
};
EOF

cat > "$TMP/Corefile" <<EOF
example.test:$PORT {
    bind 127.0.0.1
    file $TMP/zone
}
EOF

perf() {
    taskset -c "$CLIENT_CPU" dnsperf \
        -s 127.0.0.1 -p "$PORT" \
        -d "$TMP/queries.txt" -t 1 "$@"
}

bench() {
    local name="$1"
    shift

    printf '\n========== %s ==========\n' "$name"

    taskset -c "$SERVER_CPU" "$@" \
        > "$TMP/$name.log" 2>&1 &
    PID=$!

    local ready=0
    for i in {1..10}; do
        if ! kill -0 "$PID" 2>/dev/null; then
            break
        fi
        if [[ "$(dig @127.0.0.1 -p "$PORT" \
            example.test A +short +norecurse \
            +noedns +tries=1 +time=1)" == "192.0.2.42" ]]; then
            ready=1
            break
        fi
        sleep 0.5
    done

    if [[ "$ready" != 1 ]]; then
        echo "$name failed to start:"
        cat "$TMP/$name.log"
        stop_server
        return
    fi

    echo "--- single outstanding query ---"
    perf -q 1 -l 3

    for rate in 5000 15000 50000; do
        echo "--- target: $rate qps ---"
        perf -q 256 -l 5 -Q "$rate"
    done

    echo "--- unrestricted throughput ---"
    perf -q 256 -l 5

    stop_server
}

bench dnsql python3 dnsql.py --port "$PORT"

bench bind named -g -n 1 -c "$TMP/named.conf"

bench dnsmasq dnsmasq \
    --keep-in-foreground \
    --conf-file=/dev/null \
    --port="$PORT" \
    --listen-address=127.0.0.1 \
    --bind-interfaces \
    --no-resolv \
    --no-hosts \
    --auth-server=ns.example.test,127.0.0.1 \
    --auth-zone=example.test,192.0.2.0/24 \
    --auth-ttl=300 \
    --host-record=example.test,192.0.2.42

bench coredns env GOMAXPROCS=1 \
    coredns -conf "$TMP/Corefile"

echo "benchmark complete"
