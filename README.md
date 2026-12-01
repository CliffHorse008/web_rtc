# web_rtc

嵌入式 Linux 设备端纯 C WebRTC 库。宿主提供已编码的 H.264、H.265、AAC 或 Opus 数据，库负责会话、信令、ICE、RTP/RTCP、DTLS-SRTP 和多路 Track。

持续实施记录见 [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md)。其中区分了已通过测试的设备侧闭环、只有接口的模块和下一阶段实施顺序。

## 构建和测试

```sh
cmake -S . -B build -DCMAKE_C_FLAGS='-Wall -Wextra -Werror'
cmake --build build
ctest --test-dir build --output-on-failure
```

## 本地 coturn

设备通过 `rtc_context_set_ice_servers()` 配置 IPv4 STUN/TURN UDP 服务，收到映射或 relay 后由 `on_local_candidate` 回调上报 `srflx` 或 `relay`。已用本地 coturn 验证设备主动 Allocate、接收端申请 relay、设备 NAT 出流和 Host 直连，均可解码 H.264 首帧。部署及复现步骤见 [coturn 联调说明](tests/coturn/README.md)。

## 对外入口

```c
#include <rtc/rtc.h>
```

Context 使用 Linux `epoll`。宿主可以调用 `rtc_context_run_once()` 或把 `rtc_context_get_epoll_fd()` 接入自己的事件线程。日志通过 `rtc_context_set_log_callback()` 注册。媒体源通过 `rtc_source_register()` 注册，Session 通过 `rtc_session_add_source()` 选择一路或多路媒体，宿主用 `rtc_source_push_frame()` 输入编码帧。
