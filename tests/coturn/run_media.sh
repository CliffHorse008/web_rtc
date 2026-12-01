#!/usr/bin/env bash
# 顶层私有网络作为 TURN 服务器，两对 veth 分别连接设备和接收端。
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ ${1:-} != --inside ]]; then
    exec unshare -Urnm --propagation private "$PWD/tests/coturn/run_media.sh" --inside
fi
work=$(mktemp -d)
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    if [[ -f "$work/server.log" && ${1:-0} != 0 ]]; then tail -30 "$work/server.log"; fi
    rm -r -- "$work"
}
trap 'cleanup "$?"' EXIT
ip link set lo up
for n in 1 2; do
    unshare -n sleep infinity &
    pid=$!
    pids+=("$pid")
    for ((i=0; i<100; i++)); do
        [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/self/ns/net)" && -e /proc/$pid/ns/net ]] && break
        sleep .01
    done
    ip link add "link$n" type veth peer name inner
    ip link set inner netns "$pid"
    ip addr add "10.77.$n.1/24" dev "link$n"
    ip link set "link$n" up
    nsenter -t "$pid" -n ip addr add "10.77.$n.2/24" dev inner
    nsenter -t "$pid" -n ip link set inner up
    nsenter -t "$pid" -n ip link set lo up
    nsenter -t "$pid" -n tc qdisc add dev inner root netem delay 5ms
done
# 两个业务网段没有默认路由，只能访问同一网段的 coturn 接口。
if nsenter -t "${pids[0]}" -n ip route get 10.77.2.2 >/dev/null 2>&1; then exit 1; fi
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/build/test-tools${PYTHONPATH:+:$PYTHONPATH}"
export COTURN_PASSWORD
COTURN_PASSWORD=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
root="$PWD/build/coturn-root"
export LD_LIBRARY_PATH="$root/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
turnserver=${TURNSERVER:-$root/usr/bin/turnserver}
stdbuf -oL "$turnserver" -n -v --max-allocate-lifetime=4 --stale-nonce=2 --listening-ip=10.77.2.1 --relay-ip=10.77.1.1 --relay-threads=1 \
    --min-port=49160 --max-port=49200 --no-cli --no-tls --no-dtls \
    --lt-cred-mech --realm=rtc.test --user="rtc-test:$COTURN_PASSWORD" \
    --log-file=stdout --pidfile="$work/turn.pid" >"$work/server.log" 2>&1 &
pids+=("$!")
for ((i=0; i<100; i++)); do
    if ss -lun | grep -q '10.77.2.1:3478'; then break; fi
    kill -0 "${pids[2]}"
    sleep .05
done
nsenter -t "${pids[0]}" -n python3 tests/coturn/receiver.py direct "${pids[0]}" "$work"
nsenter -t "${pids[1]}" -n python3 tests/coturn/receiver.py relay "${pids[0]}" "$work"

# 交换设备与接收端所在网段，沿用同一个 coturn。只向接收端交付设备的 relay。
if nsenter -t "${pids[1]}" -n ip route get 10.77.1.2 >/dev/null 2>&1; then exit 1; fi
nsenter -t "${pids[0]}" -n python3 tests/coturn/receiver.py device-turn "${pids[1]}" "$work"
port=$(cat "$work/device-relay-port")
# 关闭时尽力释放；若最后一包遇到 stale nonce，由服务器在剩余四秒租期内回收。
for ((i=0; i<650; i++)); do
    if ! ss -lun | grep -q "10.77.1.1:$port "; then break; fi
    sleep .01
done
if ss -lun | grep -q "10.77.1.1:$port "; then exit 1; fi

# 在设备命名空间阻断所有出站 UDP，通过 TCP 传输 H.264。
mount -t tmpfs tmpfs /run
nsenter -t "${pids[1]}" -n iptables -A OUTPUT -p udp -j REJECT
nsenter -t "${pids[0]}" -n python3 tests/coturn/receiver.py device-turn-tcp "${pids[1]}" "$work"
if [[ ${RTC_TEST_DTLS:-0} == 1 ]]; then
    PYTHONPATH="$PWD/build/secure-test:$PYTHONPATH" nsenter -t "${pids[0]}" -n \
        python3 tests/coturn/secure_receiver.py --device-netns-pid "${pids[1]}" --turn-tcp-host 10.77.2.1
fi
# 两端跨独立 veth 验证直连，设备只公告本轮使用的网卡。
ip link add devtcp type veth peer name peertcp
ip link set devtcp netns "${pids[1]}"
ip link set peertcp netns "${pids[0]}"
nsenter -t "${pids[1]}" -n ip addr add 10.78.0.1/24 dev devtcp
nsenter -t "${pids[0]}" -n ip addr add 10.78.0.2/24 dev peertcp
nsenter -t "${pids[1]}" -n ip link set devtcp up
nsenter -t "${pids[0]}" -n ip link set peertcp up
nsenter -t "${pids[1]}" -n ip link set inner down
for mode in tcp-active tcp-passive; do
    nsenter -t "${pids[0]}" -n python3 tests/coturn/receiver.py "$mode" "${pids[1]}" "$work"
    if [[ ${RTC_TEST_DTLS:-0} == 1 ]]; then
        PYTHONPATH="$PWD/build/secure-test:$PYTHONPATH" nsenter -t "${pids[0]}" -n \
            python3 tests/coturn/secure_receiver.py --device-netns-pid "${pids[1]}" \
            --tcp-mode "$mode" --tcp-bridge-ip 10.78.0.2
    fi
done
nsenter -t "${pids[1]}" -n ip link del devtcp
nsenter -t "${pids[1]}" -n ip link set inner up
nsenter -t "${pids[1]}" -n iptables -D OUTPUT -p udp -j REJECT

# 再验证单层 IPv4 源 NAT 下的设备 srflx。该路径只把设备回调中的映射候选交给接收端。
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 10.77.1.2 -o link2 -j MASQUERADE
nsenter -t "${pids[0]}" -n ip route add 10.77.2.2/32 via 10.77.1.1
if nsenter -t "${pids[1]}" -n ip route get 10.77.1.2 >/dev/null 2>&1; then exit 1; fi
nsenter -t "${pids[1]}" -n "$turnserver" -n --stun-only --listening-ip=10.77.2.2 \
    --no-cli --no-tls --no-dtls --no-tcp --log-file=stdout --pidfile="$work/stun.pid" \
    >"$work/stun.log" 2>&1 &
pids+=("$!")
for ((i=0; i<100; i++)); do
    if nsenter -t "${pids[1]}" -n ss -lun | grep -q '10.77.2.2:3478'; then break; fi
    kill -0 "${pids[3]}"
    sleep .05
done
nsenter -t "${pids[1]}" -n python3 tests/coturn/receiver.py srflx "${pids[0]}" "$work"

