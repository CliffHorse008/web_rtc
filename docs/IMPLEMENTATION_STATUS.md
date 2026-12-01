# 设备端 WebRTC 实施与交接

最后核验于 2026-12-01，Ubuntu 20.04 x86_64。后续每次交付在本页更新完成项、对应测试、可复现命令及下一个验收点。

## 已确定的边界

设备网络仅要求 IPv4，码流传输必须支持 TCP 直连与 TURN/TCP 中继。ICE 候选、STUN/TURN 服务地址及网络联调均按 IPv4 验收。

嵌入式 Linux、纯 C、epoll。生产库只引入裁剪后的 mbedTLS，源码位于 `thirdparty/mbedtls/`。宿主负责采集、编码和信令传输；公共接口集中在 `include/rtc/rtc.h`。允许内部明文 RTP 和自研对端外部注入 SRTP 密钥；标准 WebRTC 采用 DTLS-SRTP。每次会话可主动发 Offer 或回应 Offer，并从多个 H.264、H.265、AAC、Opus 源中选一路或多路。coturn、aioice、aiortc 与 FFmpeg 只用于联调。

## 当前可运行的链路

宿主注册编码源并为会话选轨，交换 SDP、候选和必要的 TURN 凭证。ICE 提名后按会话模式启动 DTLS-SRTP、启用带外 SRTP 或发送明文 RTP。视频起播先通知宿主请求关键帧，成功送出媒体后定期发送 RTCP SR/SDES。设备通过 UDP、ICE-TCP 或 TURN 中继送达编码媒体，接收方向的 RTP 和 RTCP 通过回调交给宿主。

| 模块 | 已实现及验证范围 | 待补内容 |
|---|---|---|
| Context 和诊断 | 非阻塞 UDP/TCP、epoll、eventfd、timerfd，Context 支持注册或替换带会话编号和单调时间的日志回调。支持配置会话数、媒体源数和单会话轨道数上限。投帧与会话管理由同一驱动线程串行执行 | 目标板 CPU、内存、文件描述符和生命周期实测 |
| SDP 和多路 | 双角色 Offer/Answer、同一 BUNDLE 传输、ICE 凭证继承、动态 PT 和 rtpmap/关键 fmtp 匹配。Answer 保留远端媒体段顺序和 MID。宿主可显式按 MID 选源，或按源添加顺序匹配可用格式。未选中的媒体段以端口 0 拒绝 | 会话内动态增删轨，更多 fmtp 组合，多个独立 BUNDLE 组 |
| STUN 和 ICE | IPv4 STUN 并行探测、Trickle、SDP 内嵌候选与候选结束。每代保存至多 32 个远端候选，按优先级逐个检查，UDP 直连可从认证检查学习远端 peer-reflexive 地址。支持角色冲突和 Consent Freshness。选定路径连续 30 秒无有效 consent 响应后停止媒体并回收传输。宿主显式调用 Restart 后重新交换 SDP 和候选 | 继续扩展完整候选对清单、映射保活和会话内无缝切网 |
| TCP 媒体 | ICE-TCP active/passive、RFC 4571 分帧、半包与合包、非阻塞 connect/accept、部分写入续传。每连接发送队列上限 32 KiB，满时返回 RTC_EAGAIN，接收端恢复后可继续发包 | 目标板长时慢读实测，simultaneous-open 与 UDP/TCP 多候选竞速 |
| RTP 和媒体 | 每 Track 独立 SSRC、序号和时间戳偏移。H.264/H.265 支持 Annex-B 和 FU，AAC 使用 RFC 3640 的 AAC-hbr 单 AU，Opus 单包。首发请求关键帧，加密视频起播时缓存和补齐参数集。发送端定期送出 SR/SDES，各轨按同一采集时间轴映射 RTP/NTP | 用实际目标 App 测音画同步，设备发出的 RR、NACK 重传及拥塞控制后续扩展 |
| coturn | 已在本地测试目录部署。设备侧支持 TURN/UDP 和 TURN/TCP Allocate 的 401 认证、长期凭证 MD5 派生、relay 候选上报、ChannelBind、ChannelData RTP/STUN、Refresh、stale nonce 438 重试和挂断时发送 lifetime=0 请求。释放请求若遇 stale nonce，可由服务器在租约到期后回收。设备在直连失败后自动回退 TURN，也可通过 `RTC_ICE_POLICY_RELAY` 强制只走 relay。接收端申请 relay 和设备主动申请 relay 均已成功解码 | TURN/UDP 权限单独刷新、凭证过期回调、TURN/TLS、完整错误码分类及多 TURN 服务并行 |
| 媒体安全 | mbedTLS 3.6.5，按 Context 生成 P-256 临时证书，SDP 交换 SHA-256 指纹和 setup。ICE 提名后完成 DTLS 1.2 和双向指纹认证，按 RFC 5764 导出密钥。AES128_CM_HMAC_SHA1_80 用于双向 RTP 与 RTCP，加密接收按 SSRC 保留 64 包重放窗口，每代可跟踪 32 个媒体 SSRC 和 32 个控制 SSRC。自研对端支持带外注入独立方向密钥和递增 epoch 即时换钥。DTLS 和 TURN 可独立裁剪 | 宿主证书加载，目标板握手耗时，跨 epoch 的旧包宽限窗口 |

## 验收证据和复现

```sh
cmake -S . -B build -DCMAKE_C_FLAGS='-Wall -Wextra -Werror'
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

- 默认配置含 16 项 CTest。新增覆盖静默候选回退、ICE 角色冲突、认证保活、失联后描述符回收、TCP 背压和恢复、30 次 TCP/DTLS 建连挂断的文件描述符计数、带外密钥注入和换钥，以及首帧参数集缓存补发。
- **直连首帧**：独立进程使用 aioice 和设备交换凭证，接收、检查 RTP 序号与 Marker，重组 H.264 并用 FFmpeg 解码。320×180 测试帧共 9 包，逐像素等于输入码流的参考解码结果。
- **强制中继首帧**：设备与接收端处于不同 Linux 网络命名空间，没有直达路由，接收端只发布 coturn relay。两端 veth 配置 5 ms 发送延迟，中继取得同样的 9 包和像素结果。脚本退出时回收进程与私有网络。
- **设备 NAT 首帧**：设备 10.77.1.2 经 Linux MASQUERADE 向独立 coturn 发 Binding。接收端仅通过信令取得设备映射到 10.77.2.1 的 srflx，核对基地址及端口，经该映射收齐 9 个 RTP 包并逐像素校验解码结果。
- **设备 TURN 首帧**：设备在 10.77.2.2 无直达路径时向 10.77.2.1:3478 Allocate。测试开启 4 秒租约和 2 秒 stale nonce，验证 401、438、ChannelBind、Refresh 和挂断 lifetime=0。接收端只使用设备 relay 候选，收齐 9 包并逐像素校验。
- **TCP 码流验收**：设备出口封禁 UDP。独立 Python 接收端经跨命名空间的 ICE-TCP 连接验证主动和被动两种设备角色，每次收到 9 个 RTP 包并重组解码 320×180 H.264。TURN/TCP 用例用 TCP ChannelData 承载设备的 ICE 与 RTP，接收端经 coturn 的 UDP relay 收到首帧和续租后的第二帧。三个用例均比对解码像素。
- **标准加密 H.264**。设备主动发 Offer，aiortc 分别以 active/passive Answer 完成双向指纹认证和 SRTP 解密。UDP Host、设备 TURN/TCP、ICE-TCP active/passive 均验证 320×180 首帧全部 YUV 像素。后面三种场景设备侧均禁止出站 UDP，ICE-TCP 测试在接收侧用 RFC 4571 解帧适配 aiortc。每条路径都覆盖错误指纹、失败后投帧及 0 包验证。
- aiortc 发起多轨 Offer，验证双 H.264 加 Opus、仅后摄、拒绝后摄三组选择。对端解码各接受轨道，核对每轨加密 SR/SDES 与共同时间轴。H.265 和 AAC 分别由支持对应 RTP 格式的独立 DTLS/SRTP 接收端重组，解码结果与参考 YUV、PCM 逐字节匹配。测试见 [多轨和其他编码](../tests/coturn/README.md)。
- **接收侧回调**。设备注册 `on_rtp_packet` 后逐轨协商收发方向。真实 aiortc/libSRTP 对端在 UDP Host、TURN/TCP 和 ICE-TCP 两种角色下回送已协商 H.264、Opus 的 RTP 样包与视频 PLI。宿主核对媒体类型、SSRC、序号、扩展、填充和载荷，分别收到一次音频、视频、原始 PLI 与匹配视频轨道的关键帧通知。篡改及重放样包被丢弃。明文双 Session 用例覆盖 sendonly/recvonly 与 H.264 回调。回调只负责交包，接收侧组帧、解码和播放由宿主实现。
- **计时口径**：设备记录创建会话到成功发送首包。接收端另测提交 Answer 到像素验证完成，包含启动解码进程的开销。本机一次实测分别为直连 1/29 ms、接收端中继 527/549 ms、设备 NAT 32/35 ms。接收端在计时前已完成候选收集，NAT 用例还先等待了设备的 srflx 回调。目标板点播时延及其分布仍待测量。
- **加密首帧计时**。本机 x86_64 UDP Host 单次测量，设备为 DTLS server/client 时，ICE 提名至 SRTP 就绪分别为 30/34 ms，接收端提交 Answer 至交付解码帧为 78/89 ms。网络命名空间多次联调中，TURN/TCP 也出现过约 0.6 秒才解出首帧的样本，原因与分布待单独测量。记录包含测试接收端的调度延迟，目标嵌入式板仍需实测。

含加密路径的完整测试使用 `RTC_TEST_DTLS=1 tests/coturn/run_media.sh`，依赖安装、拓扑和命令见 [coturn 联调说明](../tests/coturn/README.md)。常规 CTest 可单独运行。

宿主可在生成本地 Offer 或 Answer 前通过 `rtc_track_set_msid()` 设置发送轨的 SDP `stream_id` 和 `track_id`。Offer 冒烟测试覆盖配置值、默认值、非法输入和配置时机。独立对端的多轨 Answer 测试核对 SDP 及接收轨 ID。

## 首版发布前的目标板验收

当前联调使用 x86_64 Linux。交付到目标板时，使用对应 Linux SDK 和 CMake toolchain 构建 `librtc.a`，接入实际编码器与宿主时钟。用真实接收端测发起拉流到首帧解码的 P50/P95，记录空闲与单路、多路拉流的 CPU、峰值内存和挂断前后的文件描述符数。

实机复测矩阵包括 UDP 直连、封禁设备出站 UDP 后的 ICE-TCP 和 TURN/TCP、TCP 慢读和恢复、对端异常退出、反复建连和挂断、双摄加音频与只选一路。现有标准对端覆盖 aiortc 与独立 DTLS/SRTP 接收端。目标 App 的 H.265/AAC 能力取决于其解码栈，需纳入同一硬件验收。弱网下的 DTLS 重传分布、多 TURN 服务器竞速、TURN/TLS 和无缝切网可在后续版本扩展。
