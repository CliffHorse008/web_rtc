# 本地 coturn 与首帧联调

在工程根目录执行。设备库仅链接项目代码和仓库内的 mbedTLS。以下工具只安装在开发机。

## 部署与验证

当前脚本在 Ubuntu 20.04 amd64 验证，需 apt 包索引、dpkg-deb、Python 3.8+、iproute2、util-linux 和支持 MASQUERADE 的 iptables。测试用户需要能够创建 user、network 和 mount namespace。

```sh
cmake -S . -B build && cmake --build build -j4
scripts/coturn/download_coturn.sh build/coturn-root
python3 -m pip install --target build/test-tools aioice==0.9.0 imageio-ffmpeg==0.5.1
tests/coturn/run_media.sh
```

其他发行版可以安装系统 coturn，设置 `TURNSERVER=/usr/bin/turnserver` 后运行网络测试。独立的 coturn 进程仅在测试期间运行，服务、临时凭证、设备进程和网络随用例结束回收。单独调试可前台启动 `scripts/coturn/start_coturn.sh build/coturn-root`，本地监听 127.0.0.1:3478，默认测试用户名 `rtc-test`，可通过 `COTURN_PASSWORD` 覆盖测试密码。

## 拓扑与结果判定

设备侧 10.77.1.2 和接收侧 10.77.2.2 各有独立的 veth 和路由表。coturn 在 10.77.2.1:3478 接受接收端的 TURN/UDP 分配请求，向设备侧发布 10.77.1.1 的 relay 地址。两个业务网段之间没有直达路由。所有地址和 tc 设置均在本次私有命名空间内。

1. 先在设备网段完成 Host 直连对照。
2. 再由接收网段的 aioice 强制申请 relay。设备通过公共 API 完成 Offer/Answer、认证和提名，向对端公告的 relay 发送 RTP。
3. 交换两端网段，设备向 coturn 分配 relay。先验证 TURN/UDP，再在设备命名空间禁止出站 UDP，验证 TURN/TCP 的 Allocate、ChannelBind 和 ChannelData。两个中继用例均在 4 秒分配租约到期前续租，接收端解码首帧和续租后的第二帧。
4. 保持设备 UDP 禁用，通过独立 veth 连接设备 10.78.0.1 和接收端 10.78.0.2。设备分别作为 ICE-TCP active 和 passive，接收端核验 Binding 的 HMAC 和提名，读取 RFC 4571 封装的 RTP。接收端刻意拆开发回的长度前缀并拼入空帧，验证流式解帧。
5. 恢复设备网络，在中间节点开启 MASQUERADE，验证设备发布的 srflx 候选。

各媒体用例均检查 RTP 序号、SSRC、时间戳、Marker 和解码像素。TCP 直连使用独立的 asyncio 测试端，STUN 编解码复用 aioice。运行范围与后续计划见 [实施记录](../../docs/IMPLEMENTATION_STATUS.md)。

## DTLS-SRTP 与独立接收端

`rtc_device_sender` 使用公共 C API 生成 Offer，aiortc 返回真实 Answer，并分别协商设备为 DTLS client、server。aiortc 使用 libsrtp 解密，经 PyAV 解码，再逐像素对比 FFmpeg 从原始 H.264 得到的参考帧。每种传输还会改动一次远端指纹，检查设备进入 FAILED、投帧返回 RTC_EAGAIN 且 RTP 发送包数为零。

```sh
python3 -m pip install --target build/secure-test --only-binary=:all: aiortc==1.9.0
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=build/secure-test:build/test-tools python3 tests/coturn/secure_receiver.py
RTC_TEST_DTLS=1 tests/coturn/run_media.sh
```

第一条测试命令只使用本机 IPv4 Host 候选。网络脚本在设备封禁出站 UDP 后追加三条加密链路。TURN/TCP 模式中设备通过 TCP ChannelData 通向 coturn，aiortc 只得到设备的 relay 候选。ICE-TCP 两种角色均使用跨网段 TCP 连接，接收侧通过 RFC 4571 测试适配器把帧交给仅支持 UDP 候选的 aiortc，ICE 完整性、提名、DTLS 指纹和 SRTP 解密仍由通信双方处理。生产库无 Python 依赖。

设备分别记录 ICE 提名到密钥启用、会话创建到首个 SRTP 包的毫秒数。接收端另测提交 Answer 到 PyAV 交付首帧，包含接收抖动缓冲和解码时间。用例以 25 fps 重复投入同一个 IDR，避免接收端因缺少下一时间戳而一直保留首帧。

安全用例在收到设备 H.264 首帧后，通过 aiortc 的真实 SRTP 上下文回送 H.264 和 Opus 格式的确定性 RTP 样包及针对设备视频 SSRC 的 SRTCP PLI。每种包先改动认证标签，再发送原包及其副本。测试设备使用公共回调校验包内容和目标 Track；成功时打印 `callback audio=1 video=1 rtcp_pli=1 keyframe=1`。音频验收口径为 RTP 包内容。

## 首版多轨和其他编码

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=build/secure-test:build/test-tools python3 tests/coturn/v1_offer.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=build/secure-test:build/test-tools python3 tests/coturn/v1_codecs.py
```

`v1_offer.py` 由 aiortc 发出实际 Offer，验证双 H.264 加 Opus、仅后摄、前摄加音频三组选择。脚本验证 Answer 顺序、动态 PT、逐轨拒绝、两路不同画面、Opus 解码和每轨 SRTCP SR/SDES。各轨 SR 使用相同 NTP 时间，脚本核对从各轨首包到 SR 的媒体时间差。aiortc 1.9 的测试适配跳过端口为 0 的传输，已接受轨道经实际 ICE、DTLS 和 SRTP 建连。

`v1_codecs.py` 使用独立 DTLS/SRTP 栈接收 H.265 和 AAC，重组 RTP 后用 FFmpeg 解码。H.265 对比 YUV 像素，AAC 对比 PCM。H.265 和 AAC 对端需支持对应 RTP 编码格式。
