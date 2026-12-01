#ifndef RTC_TCP_H
#define RTC_TCP_H

#include "core/rtc_internal.h"

struct rtc_tcp;

/* TCP 连接独占一个 epoll fd 注册项。连接未完成时允许先排入待发送帧。 */
enum rtc_tcp_framing { RTC_TCP_TURN, RTC_TCP_RFC4571 };
struct rtc_tcp *rtc_tcp_open(rtc_session_t *s, const struct sockaddr_in *server, enum rtc_tcp_framing framing);
/* 接管已 accept 的非阻塞连接，失败时同样回收 fd。 */
struct rtc_tcp *rtc_tcp_adopt(rtc_session_t *s, int fd);
void rtc_tcp_close(struct rtc_tcp *tcp);
/* 一次提交一个完整协议帧。缓冲区满时整帧返回 EAGAIN。 */
int rtc_tcp_write(struct rtc_tcp *tcp, const struct iovec *iov, size_t count);
/* 每次最多交付一帧，合包中其余字节留在内核，由水平触发再次通知。
 * 返回 1 表示有帧，0 表示等待，-1 表示连接结束。 */
int rtc_tcp_event(struct rtc_tcp *tcp, uint32_t events, uint8_t **frame, size_t *length);
#endif
