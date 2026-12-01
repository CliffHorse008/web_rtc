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
3. 最后在中间节点开启转发与 MASQUERADE。设备使用同一个 ICE socket 向接收网段的 coturn（10.77.2.2:3478）做 STUN 探测。接收端只添加设备回调中的 srflx，校验映射 IP 为 10.77.2.1，关联地址和端口等于设备的 Host 候选，并验证没有学到其他地址。接收端没有到 10.77.1.2 的路由。
4. 三个用例均验证分片序号、SSRC、时间戳、Marker、接收端解码和原始参考像素。任一步错误或超时返回非零退出码。

设备本端使用 `RTC_ICE_SERVER_TURN` 和凭证回调主动 Allocate，接收 relay 后通过 ChannelBind 和 ChannelData 发送 RTP。测试还将 coturn 的 allocation lifetime 设为 4 秒并开启 stale nonce，验证 Refresh 438 重试和挂断释放。其他 NAT 类型和 DTLS-SRTP 的进度见 [实施记录](../../docs/IMPLEMENTATION_STATUS.md)。
