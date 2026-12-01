"""独立 ICE-TCP 测试端。通过真实 TCP socket 解帧，只在通过认证和提名后接收 RTP。"""
import asyncio
import secrets
import struct

from aioice import Candidate, stun


class TcpPeer:
    def __init__(self, device_active, host):
        self.device_active = device_active
        self.host = host
        self.local_username = secrets.token_hex(8)
        self.local_password = secrets.token_hex(16)
        self.local_candidates = []
        self.server = self.writer = None
        self.accepted = asyncio.get_running_loop().create_future()

    async def gather_candidates(self):
        port = 9
        if self.device_active:
            def accept(reader, writer):
                if self.accepted.done():
                    writer.close()
                else:
                    self.accepted.set_result((reader, writer))
            self.server = await asyncio.start_server(accept, self.host, 0)
            port = self.server.sockets[0].getsockname()[1]
        self.local_candidates = [Candidate("test", 1, "TCP", 2128609279, self.host, port,
                                           "host", tcptype="passive" if self.device_active else "active")]

    async def add_remote_candidate(self, candidate):
        if candidate:
            assert candidate.transport.lower() == "tcp"
            assert candidate.tcptype == ("active" if self.device_active else "passive")
            self.remote = candidate

    async def recv(self):
        length, = struct.unpack("!H", await self.reader.readexactly(2))
        return await self.reader.readexactly(length)

    async def connect(self):
        if self.device_active:
            self.reader, self.writer = await self.accepted
        else:
            self.reader, self.writer = await asyncio.open_connection(self.remote.host, self.remote.port,
                                                                      local_addr=(self.host, 0))
        nominated = False
        while not nominated:
            message = stun.parse_message(await self.recv(), integrity_key=self.local_password.encode())
            assert message.message_class == stun.Class.REQUEST and message.message_method == stun.Method.BINDING
            assert message.attributes["USERNAME"] == self.local_username + ":" + self.remote_username
            assert "MESSAGE-INTEGRITY" in message.attributes and "ICE-CONTROLLING" in message.attributes
            nominated = "USE-CANDIDATE" in message.attributes
            response = stun.Message(stun.Method.BINDING, stun.Class.RESPONSE, message.transaction_id)
            response.attributes["XOR-MAPPED-ADDRESS"] = self.writer.get_extra_info("peername")
            response.add_message_integrity(self.local_password.encode())
            packet = bytes(response)
            prefix = struct.pack("!H", len(packet))
            # 拆开两字节帧头，并在同一次写入内拼接空帧与有效响应。
            self.writer.write(b"\x00\x00" + prefix[:1])
            await self.writer.drain()
            await asyncio.sleep(.005)
            self.writer.write(prefix[1:] + packet)
            await self.writer.drain()

    async def close(self):
        if self.writer:
            self.writer.close()
            await self.writer.wait_closed()
        if self.server:
            self.server.close()
            await self.server.wait_closed()
