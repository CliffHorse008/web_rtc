#include "security/rtc_identity.h"
#include "security/rtc_dtls.h"

#include <errno.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <time.h>

int rtc_crypto_random(void *user, unsigned char *out, size_t len)
{
    (void)user;
    while (len) {
        ssize_t n = getrandom(out, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        out += n;
        len -= (size_t)n;
    }
    return 0;
}

void rtc_identity_close(rtc_context_t *ctx)
{
    struct rtc_identity *id = ctx->identity;
    if (!id) return;
    mbedtls_x509_crt_free(&id->cert);
    mbedtls_pk_free(&id->key);
    free(id);
    ctx->identity = NULL;
}

/* 以当前 UTC 签发证书，预留一天时钟偏差，并兼容 32 位 time_t。 */
static int set_validity(mbedtls_x509write_cert *writer)
{
    time_t now = time(NULL);
    if (now < 0) return -1;
    int64_t end = (int64_t)now + 10LL * 365 * 86400;
    if (sizeof(time_t) == 4 && end > INT32_MAX) end = INT32_MAX;
    time_t first = now >= 86400 ? now - 86400 : 0, last = (time_t)end;
    struct tm tm;
    char from[15], until[15];
    if (!gmtime_r(&first, &tm) || !strftime(from, sizeof(from), "%Y%m%d%H%M%S", &tm) ||
        !gmtime_r(&last, &tm) || !strftime(until, sizeof(until), "%Y%m%d%H%M%S", &tm)) return -1;
    return mbedtls_x509write_crt_set_validity(writer, from, until);
}

const char *rtc_identity_fingerprint(rtc_context_t *ctx)
{
    if (ctx->identity) return ctx->identity->fingerprint;
    struct rtc_identity *id = calloc(1, sizeof(*id));
    if (!id) return NULL;
    ctx->identity = id;
    mbedtls_x509_crt_init(&id->cert);
    mbedtls_pk_init(&id->key);
    mbedtls_x509write_cert writer;
    mbedtls_x509write_crt_init(&writer);
    unsigned char serial[16] = {0}, der[1024], digest[32];
    /* Context 内复用临时设备身份，避免每次拉流重复生成 P-256 密钥。 */
    int rc = rtc_crypto_random(NULL, serial, sizeof(serial));
    serial[0] = (serial[0] & 0x7f) | 1;
    if (!rc) rc = mbedtls_pk_setup(&id->key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (!rc) rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(id->key), rtc_crypto_random, NULL);
    mbedtls_x509write_crt_set_md_alg(&writer, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&writer, &id->key);
    mbedtls_x509write_crt_set_issuer_key(&writer, &id->key);
    if (!rc) rc = mbedtls_x509write_crt_set_serial_raw(&writer, serial, sizeof(serial));
    if (!rc) rc = mbedtls_x509write_crt_set_subject_name(&writer, "CN=rtc-device");
    if (!rc) rc = mbedtls_x509write_crt_set_issuer_name(&writer, "CN=rtc-device");
    if (!rc) rc = set_validity(&writer);
    if (!rc) {
        int len = mbedtls_x509write_crt_der(&writer, der, sizeof(der), rtc_crypto_random, NULL);
        rc = len <= 0 ? -1 : mbedtls_x509_crt_parse_der(&id->cert, der + sizeof(der) - len, (size_t)len);
    }
    mbedtls_x509write_crt_free(&writer);
    if (!rc) rc = mbedtls_sha256(id->cert.raw.p, id->cert.raw.len, digest, 0);
    if (rc) {
        rtc_log_write(ctx, 0, RTC_LOG_ERROR, "dtls", "创建设备证书失败 rc=%d", rc);
        rtc_identity_close(ctx);
        return NULL;
    }
    for (size_t i = 0; i < sizeof(digest); ++i)
        snprintf(id->fingerprint + 3*i, sizeof(id->fingerprint) - 3*i, i == 31 ? "%02X" : "%02X:", digest[i]);
    return id->fingerprint;
}
