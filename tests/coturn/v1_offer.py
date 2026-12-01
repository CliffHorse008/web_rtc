"""独立 aiortc 发 Offer，验证两路视频和音频的 Answer、RTP 解码及 SRTCP 报告。"""

import argparse
import asyncio
from pathlib import Path
import subprocess
import tempfile

from aiortc import RTCConfiguration, RTCPeerConnection, RTCRtpReceiver, RTCSessionDescription
from aiortc.rtp import RtcpPacket, RtcpSrPacket, RtcpSdesPacket, RtpPacket
from aiortc.sdp import SessionDescription
from imageio_ffmpeg import get_ffmpeg_exe


def source(directory, color):
    filename = Path(directory) / (color + ".h264")
    ffmpeg = get_ffmpeg_exe()
    subprocess.run(
        [ffmpeg, "-v", "error", "-f", "lavfi", "-i", f"color={color}:s=160x96:r=25",
         "-frames:v", "1", "-c:v", "libx264", "-profile:v", "baseline", "-level", "3.1",
         "-preset", "ultrafast", "-f", "h264", str(filename)], check=True
    )
    raw = subprocess.check_output([ffmpeg, "-v", "error", "-i", str(filename),
                                   "-pix_fmt", "yuv420p", "-f", "rawvideo", "pipe:1"])
    return filename, raw


async def run(device, sources, selection):
    connection = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    process = None
    try:
        transceivers = [connection.addTransceiver(kind, direction="recvonly")
                        for kind in ("audio", "video", "video")]
        for transceiver in transceivers[1:]:
            transceiver.setCodecPreferences([
                codec for codec in RTCRtpReceiver.getCapabilities("video").codecs
                if codec.mimeType == "video/H264"])
        await connection.setLocalDescription(await connection.createOffer())
        offer = SessionDescription.parse(connection.localDescription.sdp)
        expected = [bool(selection & bit) for bit in (4, 1, 2)]
        process = await asyncio.create_subprocess_exec(
            device, str(sources[0][0]), str(sources[1][0]), str(selection),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        process.stdin.write((connection.localDescription.sdp + "END\n").encode())
        await process.stdin.drain()
        answer = (await process.stdout.readuntil(b"END\n"))[:-4].decode()
        parsed = SessionDescription.parse(answer)
        assert len(parsed.media) == len(offer.media)
        track_ids = ("mic", "front", "rear")
        accepted = []
        for index, (media, offered) in enumerate(zip(parsed.media, offer.media)):
            assert media.kind == offered.kind and media.rtp.muxId == offered.rtp.muxId
            if expected[index]:
                assert media.port != 0 and media.direction == "sendonly"
                assert len(media.fmt) == 1 and media.fmt[0] in offered.fmt
                assert len(media.ssrc) == 1 and media.ssrc[0].cname
                assert media.msid == f"device-live {track_ids[index]}"
                accepted.append(media)
            else:
                assert media.port == 0 and media.direction == "inactive"
                assert media.msid is None
        assert [media.rtp.muxId for media in accepted] == parsed.group[0].items
        assert parsed.group[0].items[0] == accepted[0].rtp.muxId
        assert all(not media.ice_candidates for media in parsed.media if media != accepted[0])

        reports, names, first_timestamps = {}, {}, {}
        for transport in {transceiver.receiver.transport for transceiver in transceivers}:
            original = transport._handle_rtcp_data

            async def on_rtcp(data, handler=original):
                for packet in RtcpPacket.parse(data):
                    if isinstance(packet, RtcpSrPacket):
                        reports[packet.ssrc] = packet.sender_info
                    if isinstance(packet, RtcpSdesPacket):
                        for chunk in packet.chunks:
                            names[chunk.ssrc] = dict(chunk.items)[1].decode()
                await handler(data)

            transport._handle_rtcp_data = on_rtcp
            original_rtp = transport._handle_rtp_data

            async def on_rtp(data, arrival_time_ms, handler=original_rtp):
                packet = RtpPacket.parse(data)
                first_timestamps.setdefault(packet.ssrc, packet.timestamp)
                await handler(data, arrival_time_ms=arrival_time_ms)

            transport._handle_rtp_data = on_rtp
        await connection.setRemoteDescription(RTCSessionDescription(sdp=answer, type="answer"))
        # aiortc 1.9 仍会启动 port=0 的 ICE transport。按 SDP 拒绝语义跳过它，
        # 让已接受的媒体使用协议栈自己的 ICE/DTLS/SRTP 实现。
        for index, transceiver in enumerate(transceivers):
            if not expected[index]:
                connection._RTCPeerConnection__remoteIce.pop(transceiver, None)
        for index, transceiver in enumerate(transceivers):
            if not expected[index]:
                assert transceiver.currentDirection == "inactive"
                continue
            assert transceiver.receiver.track.id == track_ids[index]
            frame = await transceiver.receiver.track.recv()
            if index == 0:
                assert frame.sample_rate == 48000 and frame.samples == 960
            else:
                frame = frame.reformat(format="yuv420p")
                flat = bytearray()
                for plane in frame.planes:
                    data = bytes(plane)
                    for row in range(plane.height):
                        start = row * plane.line_size
                        flat.extend(data[start:start + plane.width])
                assert flat == sources[index - 1][1]
        deadline = asyncio.get_running_loop().time() + 4
        while not all(media.ssrc[0].ssrc in reports and media.ssrc[0].ssrc in names for media in accepted):
            assert asyncio.get_running_loop().time() < deadline, (reports, names)
            await asyncio.sleep(.02)
        clock_offsets = []
        ntp_times = set()
        for media in accepted:
            ssrc = media.ssrc[0].ssrc
            assert reports[ssrc].packet_count and reports[ssrc].octet_count and reports[ssrc].ntp_timestamp
            assert names[ssrc] == media.ssrc[0].cname == accepted[0].ssrc[0].cname
            ntp_times.add(reports[ssrc].ntp_timestamp)
            delta = (reports[ssrc].rtp_timestamp - first_timestamps[ssrc]) & 0xFFFFFFFF
            clock_offsets.append(delta / (48000 if media.kind == "audio" else 90000))
        assert len(ntp_times) == 1 and max(clock_offsets) - min(clock_offsets) < .002
        assert await process.wait() == 0
        print("独立 Offer 解码与 SRTCP 报告通过，接收 MID", parsed.group[0].items, flush=True)
    finally:
        if process and process.returncode is None:
            process.kill()
            await process.wait()
        await connection.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", default="build/rtc_v1_device")
    parser.add_argument("--selection", type=int, nargs="+", default=[7, 2, 5])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        sources = [source(directory, color) for color in ("red", "blue")]
        for selection in args.selection:
            await asyncio.wait_for(run(args.device, sources, selection), 12)


if __name__ == "__main__":
    asyncio.run(main())
