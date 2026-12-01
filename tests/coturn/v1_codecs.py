"""用独立 DTLS/SRTP 接收端和 FFmpeg 核对 H.265、AAC 的真实解码。"""

import argparse
import asyncio
from pathlib import Path
import struct
import subprocess
import tempfile

from aioice import Candidate, Connection
from aiortc import RTCCertificate, RTCDtlsTransport, RTCDtlsParameters
from aiortc.rtcdtlstransport import RTCDtlsFingerprint
from imageio_ffmpeg import get_ffmpeg_exe


def decode(ffmpeg, kind, encoded):
    output = ["-pix_fmt", "yuv420p", "-f", "rawvideo"] if kind == "hevc" else ["-f", "s16le"]
    return subprocess.check_output([ffmpeg, "-v", "error", "-f", kind, "-i", "pipe:0",
                                    *output, "pipe:1"], input=encoded)


async def receive(packets, kind, pt, adts):
    start = b"\0\0\0\1"
    picture = bytearray()
    next_seq = None
    fragmented = False
    while True:
        data = await packets.get()
        assert data[0] == 128 and data[1] & 127 == pt
        sequence = int.from_bytes(data[2:4], "big")
        if next_seq is not None:
            assert sequence == next_seq
        next_seq = (sequence + 1) & 65535
        payload = data[12:]
        if kind == "aac":
            bits, size = struct.unpack("!HH", payload[:4])
            assert bits == 16 and size >> 3 == len(payload) - 4
            return adts + payload[4:]
        if (payload[0] >> 1) & 63 == 49:
            header = payload[2]
            if header & 128:
                assert not fragmented
                picture += start + bytes([(payload[0] & 0x81) | ((header & 63) << 1), payload[1]])
                fragmented = True
            assert fragmented
            picture += payload[3:]
            if header & 64:
                fragmented = False
        else:
            assert not fragmented
            picture += start + payload
        if data[1] & 128:
            assert not fragmented
            return picture


async def run(device, directory, kind):
    ffmpeg = get_ffmpeg_exe()
    args = (["-f", "lavfi", "-i", "testsrc2=s=320x180:r=25", "-frames:v", "1",
             "-c:v", "libx265", "-x265-params", "pools=1:log-level=error", "-f", "hevc"]
            if kind == "hevc" else
            ["-f", "lavfi", "-i", "sine=f=997:r=48000", "-ac", "2",
             "-frames:a", "1", "-c:a", "aac", "-f", "adts"])
    encoded = subprocess.check_output([ffmpeg, "-v", "error", *args, "pipe:1"])
    adts = b"" if kind == "hevc" else encoded[:7]
    filename = Path(directory) / kind
    filename.write_bytes(encoded[len(adts):])
    media = ("video", "2", 125, "H265/90000", "", "2") if kind == "hevc" else (
        "audio", "0", 126, "MPEG4-GENERIC/48000/2",
        "a=fmtp:126 indexLength=3;mode=AAC-hbr;indexDeltaLength=3;sizeLength=13;config=1190\r\n", "4")
    name, mid, pt, rtpmap, fmtp, selection = media
    peer = Connection(ice_controlling=True, use_ipv6=False)

    class IceTransport:
        role = "controlling"
        _recv = staticmethod(peer.recv)
        _send = staticmethod(peer.send)

    dtls = RTCDtlsTransport(IceTransport(), [RTCCertificate.generateCertificate()])
    pin = dtls.getLocalParameters().fingerprints[0]
    received = asyncio.Queue()

    async def on_rtp(data, arrival_time_ms):
        received.put_nowait(data)

    dtls._handle_rtp_data = on_rtp
    process = None
    try:
        await peer.gather_candidates()
        candidate = peer.local_candidates[0]
        offer = (f"v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=codec\r\nt=0 0\r\n"
                 f"m={name} 9 UDP/TLS/RTP/SAVPF {pt}\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\n"
                 f"a=ice-ufrag:{peer.local_username}\r\na=ice-pwd:{peer.local_password}\r\n"
                 f"a=fingerprint:{pin.algorithm} {pin.value}\r\na=setup:actpass\r\n"
                 f"a=recvonly\r\na=rtcp-mux\r\na=rtpmap:{pt} {rtpmap}\r\n{fmtp}"
                 f"a=candidate:{candidate.to_sdp()}\r\nEND\n")
        process = await asyncio.create_subprocess_exec(
            device, str(filename), str(filename), selection, kind,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        process.stdin.write(offer.encode())
        await process.stdin.drain()
        answer = (await process.stdout.readuntil(b"END\n")).decode().splitlines()
        assert f"m={name} 9 UDP/TLS/RTP/SAVPF {pt}" in answer

        def value(prefix):
            return next(line[len(prefix):] for line in answer if line.startswith(prefix))

        peer.remote_username = value("a=ice-ufrag:")
        peer.remote_password = value("a=ice-pwd:")
        await peer.add_remote_candidate(Candidate.from_sdp(value("a=candidate:")))
        await peer.add_remote_candidate(None)
        await peer.connect()
        algorithm, fingerprint = value("a=fingerprint:").split()
        assert value("a=setup:") == "active"
        await dtls.start(RTCDtlsParameters([RTCDtlsFingerprint(algorithm, fingerprint)]))
        assert dtls.state == "connected"
        result = await receive(received, kind, pt, adts)
        expected = decode(ffmpeg, kind, encoded)
        assert expected and decode(ffmpeg, kind, result) == expected
        assert await process.wait() == 0
        print(f"{kind} 独立解码与参考输出逐字节一致", flush=True)
    finally:
        if process and process.returncode is None:
            process.kill()
            await process.wait()
        await dtls.stop()
        await peer.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", default="build/rtc_v1_device")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        for kind in ("hevc", "aac"):
            await asyncio.wait_for(run(args.device, directory, kind), 10)


if __name__ == "__main__":
    asyncio.run(main())
