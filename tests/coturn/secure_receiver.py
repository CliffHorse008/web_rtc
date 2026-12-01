"""用独立 WebRTC 栈完成 ICE、DTLS、SRTP 解密及 H.264 首帧像素校验。"""
import argparse
import asyncio
import re
import subprocess
import tempfile
import time
import struct
from pathlib import Path

from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription
from imageio_ffmpeg import get_ffmpeg_exe
from aioice import Candidate
from dtls_tcp_bridge import DtlsTcpBridge


def sample_frame(directory):
    sample = Path(directory) / "idr.h264"
    ffmpeg = get_ffmpeg_exe()
    subprocess.run([ffmpeg, "-loglevel", "error", "-f", "lavfi", "-i",
                    "testsrc2=size=320x180:rate=25", "-frames:v", "1", "-c:v", "libx264",
                    "-profile:v", "baseline", "-level", "3.1", "-preset", "ultrafast",
                    "-f", "h264", str(sample)], check=True)
    raw = subprocess.check_output([ffmpeg, "-loglevel", "error", "-i", str(sample),
                                   "-pix_fmt", "yuv420p", "-f", "rawvideo", "pipe:1"])
    return sample, raw


async def verify_first_frame(receiver, expected, start):
    frame = (await receiver.track.recv()).reformat(format="yuv420p")
    elapsed = (time.monotonic() - start) * 1000
    pixels = bytearray()
    for plane in frame.planes:
        data = bytes(plane)
        for row in range(plane.height):
            offset = row * plane.line_size
            pixels.extend(data[offset:offset + plane.width])
    if (frame.width, frame.height) != (320, 180) or pixels != expected:
        raise RuntimeError("首帧解码像素不一致")
    # 通过独立 libsrtp 保护已知字节，重放与篡改均不应产生额外回调。
    transport = receiver.transport
    target = receiver.getSynchronizationSources()[0].source
    async def deliver(wire):
        await transport.transport._send(wire[:-1] + bytes([wire[-1] ^ 1]))
        await transport.transport._send(wire)
        await transport.transport._send(wire)
    for pt, ssrc in ((96, 0x01020304), (111, 0x05060708)):
        packet = struct.pack("!BBHII", 0xb1, 128 | pt, 0x1234, 7, ssrc)
        packet += bytes.fromhex("00000001 bede0001 10370000 face0002")
        await deliver(transport._tx_srtp.protect(packet))
    pli = struct.pack("!BBHII", 0x81, 206, 2, 0x11223344, target)
    await deliver(transport._tx_srtp.protect_rtcp(pli))
    return elapsed


async def exchange(command, sample, expected, peer_role, tamper, args):
    pc = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    bridge = DtlsTcpBridge(args.tcp_bridge_ip) if args.tcp_mode else None
    mode = "dtls-" + args.tcp_mode if bridge else ("dtls-turn-tcp" if args.turn_tcp_host else "dtls")
    device = await asyncio.create_subprocess_exec(
        *command, str(sample), args.turn_tcp_host or "-", mode,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    verification = None
    try:
        offer = (await device.stdout.readuntil(b"END\n"))[:-4].decode()
        if bridge:
            candidate = next(line[12:] for line in offer.splitlines() if line.startswith("a=candidate:"))
            udp = await bridge.start(Candidate.from_sdp(candidate))
            offer = re.sub(r"^a=candidate:.*$", "a=candidate:" + udp + "\r", offer, flags=re.M)
        if args.turn_tcp_host:
            relay = (await device.stdout.readline()).decode().strip()
            if " typ relay " not in relay:
                raise ValueError("未取得设备 relay 候选")
            offer = re.sub(r"^a=candidate:.*$", "a=candidate:" + relay + "\r", offer, flags=re.M)
        for kind in ("video", "audio"):
            pc.addTransceiver(kind, direction="sendrecv")
        await pc.setRemoteDescription(RTCSessionDescription(sdp=offer, type="offer"))
        answer_sdp = (await pc.createAnswer()).sdp.replace("a=setup:active", "a=setup:" + peer_role)
        await pc.setLocalDescription(RTCSessionDescription(sdp=answer_sdp, type="answer"))
        answer = pc.localDescription.sdp
        if tamper:
            answer, count = re.subn(r"(a=fingerprint:sha-256 )([0-9A-Fa-f])",
                                    lambda m: m[1] + ("1" if m[2] == "0" else "0"), answer)
            if not count:
                raise ValueError("预期 SHA-256 指纹")
        candidate = next(line[12:] for line in answer.splitlines() if line.startswith("a=candidate:")
                         and ":" not in line.split()[4] and (not bridge or line.split()[4] == args.tcp_bridge_ip))
        if bridge:
            udp = Candidate.from_sdp(candidate)
            bridge.peer = (udp.host, udp.port)
            candidate = bridge.candidate.to_sdp()
        if not tamper:
            verification = asyncio.create_task(verify_first_frame(next(r for r in pc.getReceivers() if r.track.kind == "video"),
                                                                  expected, time.monotonic()))
        device.stdin.write((answer + "END\n" + candidate + "\n").encode())
        await device.stdin.drain()
        if bridge:
            await bridge.connect()
        rc = await device.wait()
        log = (await device.stderr.read()).decode()
        print(log, end="", flush=True)
        if tamper:
            if rc != 1 or "指纹或 SRTP 密钥校验失败" not in log or "failed packets=0" not in log:
                raise RuntimeError("指纹错误用例没有在投帧前失败")
            print("错误指纹已拒绝，设备发送 0 包")
            return
        if rc:
            raise RuntimeError(f"设备未完成发送，退出码 {rc}")
        elapsed = await verification
        print(f"aiortc 解密并解码 H.264，320×180 首帧逐像素匹配，提交 Answer 至解码 {elapsed:.0f} ms")
    finally:
        if verification:
            verification.cancel()
            await asyncio.gather(verification, return_exceptions=True)
        if device.returncode is None:
            device.kill()
        await device.wait()
        await pc.close()
        if bridge:
            await bridge.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", default="build/rtc_device_sender")
    parser.add_argument("--device-netns-pid")
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--turn-tcp-host")
    transport.add_argument("--tcp-mode", choices=("tcp-active", "tcp-passive"))
    parser.add_argument("--tcp-bridge-ip", default="127.0.0.1")
    args = parser.parse_args()
    command = ["nsenter", "-t", args.device_netns_pid, "-n"] if args.device_netns_pid else []
    command.append(args.device)
    with tempfile.TemporaryDirectory() as directory:
        sample, expected = sample_frame(directory)
        for role, tamper in (("active", False), ("passive", False), ("active", True)):
            await asyncio.wait_for(exchange(command, sample, expected, role, tamper, args), 15)


if __name__ == "__main__":
    asyncio.run(main())
