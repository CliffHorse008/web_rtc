# 设备端 WebRTC 实施与交接

最后核验于 2026-12-01，Ubuntu 20.04 x86_64。后续每次交付在本页更新完成项、对应测试、可复现命令及下一个验收点。

## 已确定的边界

嵌入式 Linux、纯 C、epoll。生产库只引入裁剪后的 mbedTLS，源码位于 `thirdparty/mbedtls/`。宿主负责采集、编码和信令传输；公共接口集中在 `include/rtc/rtc.h`。允许内部明文 RTP 和自研对端外部注入 SRTP 密钥；标准 WebRTC 采用 DTLS-SRTP。每次会话可主动发 Offer 或回应 Offer，并从多个 H.264、H.265、AAC、Opus 源中选一路或多路。coturn、aioice 与 FFmpeg 只用于联调。

## 当前可运行的链路

宿主注册 H.264 源 → 选择 Track → 交换 SDP、候选与短期凭证 → ICE 认证和提名 → 同步投递 Annex-B access unit → RTP/UDP → 独立接收端解码首帧。

| 模块 | 已实现及验证范围 | 待补内容 |
|---|---|---|
| Context 和诊断 | 非阻塞 UDP、epoll、eventfd、timerfd；外部按 Context 注册日志，支持过滤、替换、注销、会话编号和单调时间 | 目标机资源上限、并发投帧、重入及长时间反复挂断测试。当前投帧与会话管理应在同一驱动线程串行调用 |
| SDP 和多路 | Offer/Answer、BUNDLE 多媒体段、ICE 凭证继承。明文发送按媒体段位置、类型、方向、MID、PT 和 RTP profile 判断轨道是否可发送 | 完整匹配 rtpmap/fmtp、按远端媒体段顺序生成 Answer、稳定 MID、逐轨拒绝及重新协商。测试只解码一路 H.264 |
| STUN 和 ICE | Offer/Answer 均可从设备 ICE socket 并行探测已配置的 IPv4 STUN/UDP 端点，通过 Trickle 上报 srflx。收集与对端认证检查各自使用 epoll 定时器。支持来源与事务匹配、映射去重、退避、超时及挂断取消。认证与提名已有 RFC 5769 向量和真实 UDP 双 Session 测试 | 每会话目前只检查一个远端地址，SDP 前只暂存最近一个。待补多候选调度、映射保活、IPv6、角色冲突、Consent Freshness、完整 Restart 及 end-of-candidates |
| RTP 和媒体 | 每 Track 独立 SSRC、序号和时间戳偏移。H.264/H.265 拆分 Annex-B 多 NAL 及 FU，AAC 单 AU、Opus 单包。明文连接经 `rtc_source_push_frame()` 实际发包，记录首包、包数和字节数 | H.265/AAC/Opus 独立解码、多源多会话发送、参数集缓存、首帧请求、背压、RTCP SR/RR/PLI/NACK 及音画同步 |
| coturn | 已在本地测试目录部署。设备侧支持 TURN/UDP Allocate 的 401 认证、长期凭证 MD5 派生、relay 候选上报、ChannelBind、ChannelData RTP/STUN、Refresh、stale nonce 438 重试和挂断 lifetime=0 释放。设备在直连失败后自动回退 TURN，也可通过 `RTC_ICE_POLICY_RELAY` 强制只走 relay。接收端申请 relay 和设备主动申请 relay 均已成功解码 | TURN/UDP 权限单独刷新、凭证过期回调、TCP/TLS、完整错误码分类及多 TURN 服务并行 |
| 媒体安全 | 裁剪的 mbedTLS 3.6.5 已用于 STUN 认证；首帧用例走内部明文模式 | DTLS 指纹目前占位。证书加载、握手、exporter、SRTP/SRTCP、重放窗口、双向密钥、外部注入接口、各安全模式编译裁剪和标准对端互操作 |

## 验收证据和复现

```sh
cmake -S . -B build -DCMAKE_C_FLAGS='-Wall -Wextra -Werror'
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

- **常规回归**：7 项 CTest 在严格警告构建及 ASan/UBSan 构建中均通过。新增 srflx 用例覆盖两台 STUN 服务、错误来源、错误事务、错误指纹、重复映射、旧代次响应和挂断。媒体用例验证 Offer/Answer 双方的 STUN 服务静默时仍能建立 Host 连接，并在探测超时前后成功投帧。
- **直连首帧**：独立进程使用 aioice 和设备交换凭证，接收、检查 RTP 序号与 Marker，重组 H.264 并用 FFmpeg 解码。320×180 测试帧共 9 包，逐像素等于输入码流的参考解码结果。
- **强制中继首帧**：设备与接收端处于不同 Linux 网络命名空间，没有直达路由，接收端只发布 coturn relay。两端 veth 配置 5 ms 发送延迟，中继取得同样的 9 包和像素结果。脚本退出时回收进程与私有网络。
- **设备 NAT 首帧**：设备 10.77.1.2 经 Linux MASQUERADE 向独立 coturn 发 Binding。接收端仅通过信令取得设备映射到 10.77.2.1 的 srflx，核对基地址及端口，经该映射收齐 9 个 RTP 包并逐像素校验解码结果。
- **设备 TURN 首帧**：设备在 10.77.2.2 无直达路径时向 10.77.2.1:3478 Allocate。测试开启 4 秒租约和 1 秒 stale nonce，验证 401、438、ChannelBind、Refresh 和挂断 lifetime=0。接收端只使用设备 relay 候选，收齐 9 包并逐像素校验。
- **计时口径**：设备记录创建会话到成功发送首包。接收端另测提交 Answer 到像素验证完成，包含启动解码进程的开销。本机一次实测分别为直连 1/29 ms、接收端中继 527/549 ms、设备 NAT 32/35 ms。接收端在计时前已完成候选收集，NAT 用例还先等待了设备的 srflx 回调。目标板点播时延及其分布仍待测量。

完整测试使用 `tests/coturn/run_media.sh`，依赖安装、拓扑和命令见 [coturn 联调说明](../tests/coturn/README.md)。常规 CTest 可单独运行。

## 下次从哪里继续

1. **TURN 完整性**。补权限单独刷新、多 TURN 服务并行竞速、凭证过期回调、TCP/TLS transport 和更完整的错误码分类。
2. **标准加密媒体**。扩展 mbedTLS 裁剪，接入证书及真实指纹、DTLS 角色与超时、SRTP exporter、自研 SRTP/SRTCP。分别验证标准 H.264/Opus 对端和自研对端的动态密钥注入。
3. **多轨和快速出流**。完善 SDP 参数匹配，接通 RTCP、编码器关键帧回调和参数集。以双视频加音频、仅选一路、其中一轨被拒绝为验收场景。以对端首次解码为首帧指标。
4. **设备验收**。扩展 NAT 类型、丢包、乱序、UDP 受限、网络切换及重复拉流挂断，记录 CPU、内存和首帧 P50/P95。当前网络测试覆盖分网隔离、固定延迟、单层 IPv4 源 NAT 和设备主动 TURN。
