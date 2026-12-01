#ifndef RTC_STUN_H
#define RTC_STUN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define RTC_STUN_TRANSACTION_ID_SIZE 12
#define RTC_STUN_HEADER_SIZE 20
#define RTC_STUN_MAGIC_COOKIE 0x2112A442u
#define RTC_STUN_ATTR_XOR_MAPPED_ADDRESS 0x0020

enum {
    RTC_STUN_USERNAME = 0x0006, RTC_STUN_INTEGRITY = 0x0008,
    RTC_STUN_PRIORITY = 0x0024, RTC_STUN_USE_CANDIDATE = 0x0025,
    RTC_STUN_FINGERPRINT = 0x8028, RTC_STUN_CONTROLLED = 0x8029,
    RTC_STUN_CONTROLLING = 0x802a
};

typedef enum {
    RTC_STUN_BINDING_REQUEST = 0x0001,
    RTC_STUN_BINDING_SUCCESS_RESPONSE = 0x0101,
    RTC_STUN_BINDING_ERROR_RESPONSE = 0x0111
} rtc_stun_message_type_t;

typedef struct {
    uint8_t transaction_id[RTC_STUN_TRANSACTION_ID_SIZE];
    uint16_t role_attribute;
    uint64_t tie_breaker;
    int has_priority;
    uint32_t priority;
    int nominated;
    const uint8_t *username; /* 借用原始数据报，按 username_length 读取。 */
    size_t username_length;
    size_t integrity_offset;
    size_t fingerprint_offset;
    uint16_t type;
    uint16_t error_code;
    uint8_t mapped_address_family;
    uint16_t mapped_port;
    uint8_t mapped_address[16];
    int has_mapped_address;
} rtc_stun_message_t;

/* 生成 96 位事务 ID。返回 0 表示成功。 */
int rtc_stun_generate_transaction_id(uint8_t transaction_id[RTC_STUN_TRANSACTION_ID_SIZE]);

/* 编码 STUN Binding Request。请求不带长属性，适合 ICE 首次探测。 */
int rtc_stun_build_binding_request(
    const uint8_t transaction_id[RTC_STUN_TRANSACTION_ID_SIZE],
    uint8_t *buffer,
    size_t capacity,
    size_t *length);

/* 解析 STUN 响应，提取 XOR-MAPPED-ADDRESS 和 ERROR-CODE。 */
int rtc_stun_parse_message(
    const uint8_t *buffer,
    size_t length,
    rtc_stun_message_t *message);

/* 构造 Binding Success Response，用于本地 ICE Host-to-Host 闭环。 */
int rtc_stun_build_binding_success(
    const rtc_stun_message_t *request,
    const struct sockaddr *peer_address,
    socklen_t peer_address_length,
    uint8_t *buffer,
    size_t capacity,
    size_t *length);

int rtc_stun_sign_key(uint8_t *packet, size_t capacity, size_t *length, const uint8_t *key, size_t key_size);
int rtc_stun_verify_key(uint8_t *packet, const rtc_stun_message_t *msg, const uint8_t *key, size_t key_size);
int rtc_stun_sign(uint8_t *packet, size_t capacity, size_t *length, const char *password);
int rtc_stun_verify(uint8_t *packet, const rtc_stun_message_t *msg, const char *password);
/* 传入已成功解析的数据报，校验其末尾的 FINGERPRINT。 */
int rtc_stun_valid_fingerprint(const uint8_t *packet, const rtc_stun_message_t *msg);
int rtc_stun_build_check(const uint8_t transaction[12], const char *destination,
                         const char *source, const char *password, uint64_t tie_breaker,
                         int controlling, int nominate, uint8_t *packet, size_t capacity,
                         size_t *length);
int rtc_stun_build_consent(const uint8_t transaction[12], const char *destination,
                           const char *source, const char *password,
                           uint8_t *packet, size_t capacity, size_t *length);
int rtc_stun_build_role_conflict(const rtc_stun_message_t *request, const char *password,
                                 uint8_t *packet, size_t capacity, size_t *length);

#endif
