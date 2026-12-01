"""独立 ICE 接收端：限制候选类型，重组 H.264，再按解码像素校验完整的一帧。"""
import asyncio
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

from tcp_peer import TcpPeer
from aioice import Candidate, Connection, TransportPolicy
from imageio_ffmpeg import get_ffmpeg_exe


def pixels(ffmpeg, access_unit):
    return subprocess.check_output([ffmpeg, "-loglevel", "error", "-f", "h264", "-i", "pipe:0",
                                    "-frames:v", "1", "-pix_fmt", "yuv420p", "-f", "rawvideo",
                                    "pipe:1"], input=access_unit, timeout=10)


async def receive_frame(peer):
    frame = bytearray()
    last_sequence = timestamp = ssrc = None
    in_fragment = False
    packets = 0
    while True:
        packet = await peer.recv()
        if len(packet) >= 2 and 192 <= packet[1] <= 223:
            continue  # Sender Report 与媒体复用 ICE 组件。
        version, flags, sequence, stamp, stream = struct.unpack("!BBHII", packet[:12])
        assert version == 128 and flags & 127 == 96
        if packets:
            assert sequence == (last_sequence + 1) % 65536 and (stamp, stream) == (timestamp, ssrc)
        last_sequence, timestamp, ssrc = sequence, stamp, stream
        packets += 1
        nal = packet[12:]
        if nal[0] & 31 == 28:
            if nal[1] & 128:
                assert not in_fragment
                frame.extend(b"\0\0\1" + bytes([(nal[0] & 224) | (nal[1] & 31)]))
                in_fragment = True
            assert in_fragment
            frame.extend(nal[2:])
            if nal[1] & 64:
                in_fragment = False
        else:
            assert not in_fragment
            frame.extend(b"\0\0\1" + nal)
        if flags & 128:
            assert not in_fragment and packets > 1
            return bytes(frame), packets


async def run(mode, device_pid, workdir):
    ffmpeg = get_ffmpeg_exe()
    sample = Path(workdir) / "input.h264"
    subprocess.run([ffmpeg, "-loglevel", "error", "-y", "-f", "lavfi", "-i",
                    "testsrc2=size=320x180:rate=1", "-frames:v", "1", "-c:v", "libx264",
                    "-preset", "ultrafast", "-f", "h264", str(sample)], check=True)
    expected = pixels(ffmpeg, sample.read_bytes())
    relay = mode == "relay"
    direct_tcp = mode in ("tcp-active", "tcp-passive")
    device_turn = mode in ("device-turn", "device-turn-tcp")
    if direct_tcp:
        peer = TcpPeer(mode == "tcp-active", "10.78.0.2")
        device_args = ["-", mode]
    else:
        peer = Connection(ice_controlling=False, use_ipv6=False,
                          turn_server=("10.77.2.1", 3478) if relay else None,
                          turn_username="rtc-test", turn_password=os.environ["COTURN_PASSWORD"],
                          transport_policy=TransportPolicy.RELAY if relay else TransportPolicy.ALL)
        device_args = []
        if device_turn:
            device_args = ["10.77.2.1", "turn-tcp" if mode == "device-turn-tcp" else "turn"]
        elif mode == "srflx":
            device_args = ["10.77.2.2"]
    process = None
    try:
        await peer.gather_candidates()
        candidates = peer.local_candidates
        kind = "relay" if relay else "host"
        assert candidates and all(c.type == kind for c in candidates), candidates
        remote = candidates[0]
        process = await asyncio.create_subprocess_exec(
            "nsenter", "-t", device_pid, "-n", "build/rtc_device_sender", str(sample),
            *device_args,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        offer = (await process.stdout.readuntil(b"END\n")).decode().splitlines()
        def value(prefix):
            return next(line[len(prefix):] for line in offer if line.startswith(prefix))
        peer.remote_username = value("a=ice-ufrag:")
        peer.remote_password = value("a=ice-pwd:")
        device = None if device_turn else Candidate.from_sdp(value("a=candidate:"))
        if mode == "srflx" or device_turn:
            mapped = Candidate.from_sdp((await process.stdout.readline()).decode().strip())
            assert (mapped.type, mapped.host) == (("relay", "10.77.1.1") if device_turn
                                                   else ("srflx", "10.77.2.1")), mapped
            assert mapped.related_port > 0
            if device:
                assert mapped.related_address == device.host
                assert mapped.related_port == device.port
            device = mapped
        await peer.add_remote_candidate(device)
        await peer.add_remote_candidate(None)
        answer = ("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=receiver\r\nt=0 0\r\n"
                  f"a=ice-ufrag:{peer.local_username}\r\na=ice-pwd:{peer.local_password}\r\n"
                  "m=video 9 RTP/AVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:v0\r\na=recvonly\r\n"
                  "a=rtcp-mux\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1\r\n")
        start = time.monotonic()
        process.stdin.write((answer + "END\n" + remote.to_sdp() + "\n").encode())
        await process.stdin.drain()
        await peer.connect()
        frame, count = await receive_frame(peer)
        if mode == "srflx" or device_turn:
            assert peer.remote_candidates and peer.remote_candidates[0] == device, peer.remote_candidates
            if mode == "srflx":
                assert all(c.type in ("srflx", "prflx") for c in peer.remote_candidates)
        assert pixels(ffmpeg, frame) == expected and len(expected) == 320 * 180 * 3 // 2
        elapsed = (time.monotonic() - start) * 1000
        if device_turn:
            later, packets = await asyncio.wait_for(receive_frame(peer), 20)
            assert packets == count and pixels(ffmpeg, later) == expected
            process.stdin.write(b"CLOSE\n")
            await process.stdin.drain()
            (Path(workdir) / "device-relay-port").write_text(str(device.port))
        assert await process.wait() == 0
        print(f"{mode}: device {device.type} {device.host}:{device.port}, peer {kind} {remote.host}:{remote.port}, {count} RTP packets, "
              f"decoded 320x180, answer-to-verified-frame={elapsed:.0f} ms")
    finally:
        if process and process.returncode is None:
            process.kill()
            await process.wait()
        await peer.close()


asyncio.run(asyncio.wait_for(run(*sys.argv[1:]), 20))
