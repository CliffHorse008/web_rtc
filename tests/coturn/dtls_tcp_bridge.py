"""aiortc 只收 UDP 候选；测试端在同一命名空间解开 RFC 4571 帧，原样交付报文。"""
import asyncio
import struct

from aioice import Candidate


class DtlsTcpBridge(asyncio.DatagramProtocol):
    def __init__(self, host):
        self.host = host
        self.writer = self.server = self.udp = self.reader_task = None
        self.peer = None
        self.pending = []

    async def start(self, device):
        self.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: self, local_addr=(self.host, 0))
        self.device = device
        port = 9
        if device.tcptype == "active":
            self.server = await asyncio.start_server(self.attach, self.host, 0)
            port = self.server.sockets[0].getsockname()[1]
        self.candidate = Candidate("tcp", 1, "tcp", device.priority, self.host, port, "host",
                                   tcptype="passive" if device.tcptype == "active" else "active")
        return Candidate("bridge", 1, "udp", device.priority, self.host,
                         self.udp.get_extra_info("sockname")[1], "host").to_sdp()

    def attach(self, reader, writer):
        self.writer = writer
        for frame in self.pending:
            writer.write(frame)
        self.pending.clear()
        self.reader_task = asyncio.create_task(self.forward(reader))

    async def connect(self):
        if self.device.tcptype == "passive":
            self.attach(*await asyncio.open_connection(self.device.host, self.device.port,
                                                       local_addr=(self.host, 0)))

    async def forward(self, reader):
        try:
            while True:
                length, = struct.unpack("!H", await reader.readexactly(2))
                data = await reader.readexactly(length)
                if data and self.peer:
                    self.udp.sendto(data, self.peer)
        except asyncio.IncompleteReadError:
            pass

    def datagram_received(self, data, addr):
        if addr != self.peer:
            return
        frame = struct.pack("!H", len(data)) + data
        if not self.writer:
            self.pending.append(frame)
        elif not self.writer.is_closing():
            self.writer.write(frame)

    async def close(self):
        if self.reader_task:
            self.reader_task.cancel()
            await asyncio.gather(self.reader_task, return_exceptions=True)
        if self.writer:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except (BrokenPipeError, ConnectionResetError):
                pass  # 设备已退出；收发断言在关闭适配器前完成。
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        if self.udp:
            self.udp.close()
