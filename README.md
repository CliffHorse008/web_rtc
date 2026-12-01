# web_rtc

嵌入式 Linux 设备端纯 C WebRTC 库。宿主提供已编码的 H.264、H.265、AAC 或 Opus 数据，库负责会话、信令、ICE、RTP/RTCP、DTLS-SRTP 和多路 Track。

首版设备侧能力、联调结果与目标板发布验收见 [实施记录](docs/IMPLEMENTATION_STATUS.md)。

## 构建和测试

公共头文件的 `RTC_VERSION` 提供编译时版本号。调用 `rtc_get_version()` 可查看实际链接的库版本。注册 INFO 或 DEBUG 日志回调时，库会输出 `version=` 字段，方便移植联调。

```sh
cmake -S . -B build -DCMAKE_C_FLAGS='-Wall -Wextra -Werror'
cmake --build build
ctest --test-dir build --output-on-failure
```

## 本地 coturn

设备通过 `rtc_context_set_ice_servers()` 配置 IPv4 STUN/UDP 和 TURN 服务，收到映射或 relay 后由 `on_local_candidate` 回调上报 `srflx` 或 `relay`。已用本地 coturn 验证设备主动 Allocate、接收端申请 relay、设备 NAT 出流和 Host 直连，均可解码 H.264 首帧。部署及复现步骤见 [coturn 联调说明](tests/coturn/README.md)。

## 通过 TCP 发送码流

- **ICE-TCP 直连**。创建会话时把 `rtc_session_config_t.direct_tcp` 设为 `RTC_ICE_TCP_ACTIVE`（设备发起连接）或 `RTC_ICE_TCP_PASSIVE`（设备监听）。对端配置互补角色并交换 TCP 候选。设备在同一条连接上完成 ICE 认证、提名和 RFC 4571 RTP 传输。
- **TURN/TCP 中继**。将服务器配置为 `RTC_ICE_SERVER_TURN` 和 `RTC_ICE_TRANSPORT_TCP`，通过凭证回调提供用户名与密码。要强制设备出口走 TCP，请选择该服务器，保持 `direct_tcp` 为零，并设置 `ice_policy = RTC_ICE_POLICY_RELAY`。设备与 coturn 间的媒体走 TCP，coturn 向对端提供 UDP relay。
- 两种模式都通过 `rtc_source_push_frame()` 输入编码帧，并持续驱动 Context 的 epoll。两种模式已验证明文及 DTLS-SRTP 的 H.264 首帧。ICE-TCP 加密验收在接收侧使用 RFC 4571 测试适配器。

## 发送加密媒体

创建会话时设置 `security_mode = RTC_SECURITY_DTLS_SRTP`。宿主通过可信信令交换 SDP 与候选，持续驱动 epoll。库按 Context 复用自签 P-256 证书，提名后按协商角色执行 DTLS 1.2，校验对端 SHA-256 指纹并派生 SRTP 密钥。状态进入 `RTC_SESSION_CONNECTED` 后即可向选定轨道投帧。加密收发使用 AES128_CM_HMAC_SHA1_80，发送端定期发出 SRTCP Sender Report 和 SDES CNAME。需要同步的轨道使用同一采集时间原点。

自研对端可选 `RTC_SECURITY_PRESHARED_SRTP`，通过可信信令带外交付双方独立的发送与接收密钥。使用 `rtc_session_set_srtp_keys()` 安装，双方同步切换更高的 epoch，每一代使用新的密钥与盐。

`RTC_ENABLE_DTLS` 和 `RTC_ENABLE_TURN` 默认开启。配置 CMake 时可独立设为 `OFF`。裁掉 DTLS 后保留明文媒体模式。设备端只使用仓库内裁剪的 mbedTLS。标准接收端解码测试见 [联调说明](tests/coturn/README.md)。

## 回应拉流 Offer

用 `rtc_session_set_remote_description()` 设置对端 Offer。宿主可以用 `rtc_session_add_source_for_mid()` 将指定摄像头或麦克风绑定到相应的远端 MID，也可以用 `rtc_session_add_source()` 按媒体格式自动匹配。调用 `rtc_session_create_answer()` 后，Answer 继承对端媒体段顺序和协商出的 PT，未选中的媒体段以端口 0 拒绝。

添加 Track 后，可在生成本地 Offer 或 Answer 前调用 `rtc_track_set_msid(track, "device-live", "camera-front")`，让发送轨在 SDP 中声明 `a=msid:device-live camera-front`。同一媒体流的摄像头和麦克风可以共用 `stream_id`，各自指定唯一的 `track_id`。

## 将收到的包交给宿主

创建 Session 时将 `rtc_callbacks_t` 零初始化，再按需设置以下回调。已有宿主应使用更新后的头文件重新编译。

| 回调 | 上层收到的内容 |
|---|---|
| `on_rtp_packet` | 每个入站 RTP 包的媒体类型、编码、远端 SSRC 和完整明文包，保留 CSRC、扩展与填充。宿主自行解包、组帧或转发 |
| `on_rtcp_packet` | 整个 RTCP 数据报，复合包一起交付，宿主可读取接收报告等反馈 |
| `on_need_keyframe` | 首次可发或对端 PLI 指向的本地视频 Track，宿主通知对应编码器产生关键帧 |

注册 RTP 回调后，设备在所选轨道上协商接收方向。只推流的宿主可保持该回调为空。接收回调在 Context 事件线程同步执行，异步处理须先复制数据。加密会话仅交付通过认证与防重放检查的包。

## 对外入口

```c
#include <rtc/rtc.h>
```

Context 使用 Linux `epoll`。宿主可以调用 `rtc_context_run_once()` 或把 `rtc_context_get_epoll_fd()` 接入自己的事件线程。日志通过 `rtc_context_set_log_callback()` 注册。媒体源通过 `rtc_source_register()` 注册，Session 通过 `rtc_session_add_source()` 选择一路或多路媒体，宿主用 `rtc_source_push_frame()` 输入编码帧。
