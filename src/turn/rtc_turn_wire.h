#ifndef RTC_TURN_WIRE_H
#define RTC_TURN_WIRE_H
#include "stun/rtc_stun.h"
#include <netinet/in.h>

/* 一个控制事务占用固定缓冲区，重传复用相同的事务 ID 和认证属性。 */
enum { TURN_ALLOCATE = 3, TURN_REFRESH = 4, TURN_CHANNEL_BIND = 9 };
struct turn_auth {
    char username[513];
    char realm[128];
    char nonce[764];
    uint8_t key[16];
};
struct turn_result {
    char realm[128];
    char nonce[764];
    struct sockaddr_in relay;
    uint32_t lifetime;
};
int turn_build_request(uint8_t *packet, size_t capacity, size_t *length, unsigned method,
                       const struct turn_auth *auth, const struct sockaddr_in *peer,
                       uint16_t channel, uint32_t lifetime);
int turn_read_result(const uint8_t *packet, size_t size, struct turn_result *result);
int turn_make_key(struct turn_auth *auth, const char *password);
#endif
