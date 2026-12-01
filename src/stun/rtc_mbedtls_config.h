#ifndef RTC_MBEDTLS_CONFIG_H
#define RTC_MBEDTLS_CONFIG_H
/* ICE HMAC 使用 SHA-1；TURN 传统长期凭证另外需要 MD5 派生二进制密钥。 */
#ifdef RTC_ENABLE_TURN
#define MBEDTLS_MD5_C
#endif
#define MBEDTLS_MD_C
#define MBEDTLS_SHA1_C
#endif
