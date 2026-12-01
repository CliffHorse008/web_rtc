#ifndef RTC_IDENTITY_H
#define RTC_IDENTITY_H
#include "core/rtc_internal.h"
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>

struct rtc_identity {
    mbedtls_pk_context key;
    mbedtls_x509_crt cert;
    char fingerprint[96];
};
int rtc_crypto_random(void *user, unsigned char *out, size_t len);
#endif
