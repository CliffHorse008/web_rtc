#include "sdp/rtc_sdp.h"
#include "security/rtc_dtls.h"
#include "ice/rtc_ice.h"
#include <ctype.h>
#include <strings.h>

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define SDP_INITIAL_CAPACITY 2048

typedef struct {
    char *data;
    size_t length;
    size_t capacity;
} sdp_builder_t;

static int builder_reserve(sdp_builder_t *builder, size_t extra)
{
    size_t required;
    size_t capacity;
    char *data;

    if (extra > SIZE_MAX - builder->length - 1) {
        return RTC_EPROTO;
    }
    required = builder->length + extra + 1;
    if (required <= builder->capacity) {
        return RTC_OK;
    }
    capacity = builder->capacity ? builder->capacity : SDP_INITIAL_CAPACITY;
    while (capacity < required) {
        if (capacity > SIZE_MAX / 2) {
            capacity = required;
            break;
        }
        capacity *= 2;
    }
    data = realloc(builder->data, capacity);
    if (!data) {
        return RTC_ENOMEM;
    }
    builder->data = data;
    builder->capacity = capacity;
    return RTC_OK;
}

static int builder_append(sdp_builder_t *builder, const char *text)
{
    size_t length;
    int result;

    if (!text) {
        return RTC_EINVAL;
    }
    length = strlen(text);
    result = builder_reserve(builder, length);
    if (result != RTC_OK) {
        return result;
    }
    memcpy(builder->data + builder->length, text, length);
    builder->length += length;
    builder->data[builder->length] = '\0';
    return RTC_OK;
}

static int builder_append_format(sdp_builder_t *builder, const char *format, ...)
{
    va_list arguments;
    va_list copy;
    int length;
    int result;

    va_start(arguments, format);
    va_copy(copy, arguments);
    length = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (length < 0) {
        va_end(arguments);
        return RTC_EPROTO;
    }
    result = builder_reserve(builder, (size_t)length);
    if (result == RTC_OK) {
        (void)vsnprintf(builder->data + builder->length,
                        builder->capacity - builder->length,
                        format, arguments);
        builder->length += (size_t)length;
    }
    va_end(arguments);
    return result;
}

static const char *codec_name(rtc_codec_t codec)
{
    switch (codec) {
    case RTC_CODEC_H264: return "H264";
    case RTC_CODEC_H265: return "H265";
    case RTC_CODEC_AAC: return "MPEG4-GENERIC";
    case RTC_CODEC_OPUS: return "opus";
    default: return NULL;
    }
}

static const char *media_name(rtc_media_type_t type)
{
    return type == RTC_MEDIA_AUDIO ? "audio" : "video";
}

static unsigned clock_rate(const rtc_source_info_t *format)
{
    if (format->codec == RTC_CODEC_OPUS) return 48000;
    return format->media_type == RTC_MEDIA_VIDEO ? 90000 : format->clock_rate;
}

static unsigned channels(const rtc_source_info_t *format)
{
    return format->codec == RTC_CODEC_OPUS || !format->channels ? 2 : format->channels;
}

static const char *local_fmtp(const rtc_source_info_t *format)
{
    if (format->fmtp && format->fmtp[0]) return format->fmtp;
    if (format->codec == RTC_CODEC_H264)
        return "packetization-mode=1;profile-level-id=42e01f;level-asymmetry-allowed=1";
    return "";
}

static int append_media(sdp_builder_t *builder, const rtc_track_t *track, const char *mid,
                        const char *profile, unsigned payload, int send, int receive, int pli)
{
    rtc_source_info_t *format = &track->source->info;
    const char *encoding = codec_name(format->codec);
    const char *media = media_name(format->media_type);
    int result;

    if (!encoding) {
        return RTC_EUNSUPPORTED;
    }
    result = builder_append_format(builder, "m=%s 9 %s %u\r\nc=IN IP4 0.0.0.0\r\n", media, profile, payload);
    if (result != RTC_OK) return result;
    if (*mid) result = builder_append_format(builder, "a=mid:%s\r\n", mid);
    if (result != RTC_OK) return result;
    result = builder_append_format(builder, "a=%s\r\n", send ? (receive ? "sendrecv" : "sendonly") : (receive ? "recvonly" : "inactive"));
    if (result != RTC_OK) return result;
    result = builder_append(builder, "a=rtcp-mux\r\n");
    if (result != RTC_OK) return result;
    if (format->media_type == RTC_MEDIA_AUDIO) {
        result = builder_append_format(builder, "a=rtpmap:%u %s/%u/%u\r\n",
                                       payload, encoding, clock_rate(format), channels(format));
    } else {
        result = builder_append_format(builder, "a=rtpmap:%u %s/%u\r\n",
                                       payload, encoding, clock_rate(format));
    }
    if (result != RTC_OK) return result;
    const char *fmtp = local_fmtp(format);
    if (*fmtp) {
        result = builder_append_format(builder, "a=fmtp:%u %s\r\n", payload, fmtp);
        if (result != RTC_OK) return result;
    }
    if (send) {
        result = builder_append_format(builder, "a=msid:%s %s\r\n"
                                       "a=ssrc:%u cname:%s\r\n",
                                       track->msid_stream_id, track->msid_track_id,
                                       track->rtp.ssrc, track->session->rtcp_cname);
        if (result != RTC_OK) return result;
    }
    if (send && pli && format->media_type == RTC_MEDIA_VIDEO)
        return builder_append_format(builder, "a=rtcp-fb:%u nack pli\r\n", payload);
    return result;
}

static int build_common_header(sdp_builder_t *builder)
{
    return builder_append(builder,
        "v=0\r\n"
        "o=- 0 0 IN IP4 0.0.0.0\r\n"
        "s=rtc-device\r\n"
        "t=0 0\r\n"
        "a=msid-semantic: WMS *\r\n");
}

static int valid_token(const char *value, size_t max_length)
{
    size_t length = strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                                  "!#$%&'*+-.^_`{|}~");
    return length && length <= max_length && !value[length];
}

int rtc_sdp_valid_mid(const char *mid)
{
    return valid_token(mid, 31);
}

int rtc_sdp_valid_msid(const char *id)
{
    return valid_token(id, 64);
}

/* 查找指定 PT 的属性。返回的范围借用本次解析的 SDP，截止在换行前。 */
static const char *payload_attribute(const rtc_sdp_remote_media_t *media,
                                     const char *prefix, unsigned pt)
{
    size_t count = strlen(prefix);
    for (const char *line = media->attributes; line < media->end;) {
        if (!strncmp(line, prefix, count)) {
            char *end;
            unsigned long value = strtoul(line + count, &end, 10);
            if (end != line + count && value == pt && *end == ' ') return end + 1;
        }
        line += strcspn(line, "\r\n");
        line += strspn(line, "\r\n");
    }
    return "";
}

static size_t fmtp_value(const char *fmtp, const char *key, const char **value)
{
    size_t n = strlen(key);
    const char *end = fmtp + strcspn(fmtp, "\r\n");
    while (fmtp < end) {
        fmtp += strspn(fmtp, " \t;");
        if (fmtp >= end) break;
        const char *next = fmtp + strcspn(fmtp, ";\r\n");
        if ((size_t)(next - fmtp) > n && !strncasecmp(fmtp, key, n) && fmtp[n] == '=') {
            *value = fmtp + n + 1;
            while (next > *value && (next[-1] == ' ' || next[-1] == '\t')) --next;
            return (size_t)(next - *value);
        }
        fmtp = next;
    }
    *value = "";
    return 0;
}

static int fmtp_equal(const char *local, const char *remote, const char *key, const char *fallback)
{
    const char *a, *b;
    size_t n = fmtp_value(local, key, &a), m = fmtp_value(remote, key, &b);
    if (!n) { a = fallback; n = strlen(a); }
    if (!m) { b = fallback; m = strlen(b); }
    return n == m && !strncasecmp(a, b, n);
}

static int fmtp_is(const char *fmtp, const char *key, const char *value, const char *fallback)
{
    const char *found;
    size_t n = fmtp_value(fmtp, key, &found);
    if (!n) { found = fallback; n = strlen(found); }
    return n == strlen(value) && !strncasecmp(found, value, n);
}

static int compatible_h264(const char *local, const char *remote)
{
    const char *a, *b;
    size_t n = fmtp_value(local, "profile-level-id", &a);
    size_t m = fmtp_value(remote, "profile-level-id", &b);
    if (!n) { a = "42e01f"; n = 6; }
    if (!m) { b = "42e01f"; m = 6; }
    if (n != 6 || m != 6 || strspn(a, "0123456789abcdefABCDEF") != 6 ||
        strspn(b, "0123456789abcdefABCDEF") != 6 || strncasecmp(a, b, 4)) return 0;
    return !strncasecmp(a + 4, b + 4, 2) ||
           (fmtp_is(local, "level-asymmetry-allowed", "1", "0") &&
            fmtp_is(remote, "level-asymmetry-allowed", "1", "0"));
}

static int compatible_payload(const rtc_track_t *t, const rtc_sdp_remote_media_t *m,
                              unsigned pt, int legacy)
{
    const rtc_source_info_t *format = &t->source->info;
    if (pt > 127 || (pt >= 64 && pt <= 95) || !m->payloads[pt]) return 0;
    const char *map = payload_attribute(m, "a=rtpmap:", pt);
    if (legacy && !*map) return pt == t->preferred_pt;
    if (m->encoding[pt] != (unsigned)format->codec + 1) return 0;
    const char *slash = strchr(map, '/');
    if (!slash || slash >= map + strcspn(map, "\r\n")) return 0;
    char *end;
    unsigned long rate = strtoul(slash + 1, &end, 10);
    unsigned long audio_channels = 1;
    if (*end == '/') audio_channels = strtoul(end + 1, &end, 10);
    if (rate != clock_rate(format) || (*end && *end != '\r' && *end != '\n') ||
        (format->media_type == RTC_MEDIA_AUDIO && audio_channels != channels(format))) return 0;
    const char *local = local_fmtp(format);
    const char *remote = payload_attribute(m, "a=fmtp:", pt);
    if (format->codec == RTC_CODEC_H264)
        return (legacy && !*remote) ||
               (fmtp_is(local, "packetization-mode", "1", "0") &&
                fmtp_is(remote, "packetization-mode", "1", "0") && compatible_h264(local, remote));
    if (format->codec == RTC_CODEC_H265)
        return fmtp_equal(local, remote, "profile-id", "1") &&
               fmtp_equal(local, remote, "tier-flag", "0") &&
               fmtp_equal(local, remote, "level-id", "93") &&
               fmtp_is(remote, "sprop-max-don-diff", "0", "0") &&
               fmtp_is(local, "sprop-max-don-diff", "0", "0");
    if (format->codec == RTC_CODEC_AAC)
        return fmtp_is(local, "mode", "AAC-hbr", "") && fmtp_equal(local, remote, "mode", "") &&
               fmtp_is(local, "sizelength", "13", "") && fmtp_equal(local, remote, "sizelength", "") &&
               fmtp_is(local, "indexlength", "3", "") && fmtp_equal(local, remote, "indexlength", "") &&
               fmtp_is(local, "indexdeltalength", "3", "") && fmtp_equal(local, remote, "indexdeltalength", "") &&
               fmtp_equal(local, remote, "config", "");
    return 1;
}

static int usable_media(const rtc_track_t *t, const rtc_sdp_remote_media_t *m)
{
    rtc_security_mode_t mode = t->session->config.security_mode;
    int profile = mode == RTC_SECURITY_PLAINTEXT ? m->plaintext :
                  mode == RTC_SECURITY_PRESHARED_SRTP ? m->preshared && m->rtcp_mux :
                  m->secure && m->rtcp_mux;
    return (!m->rejected || (m->bundle_only && m->bundled)) &&
           profile &&
           !strcmp(m->kind, media_name(t->source->info.media_type));
}

static void set_track(rtc_track_t *t, const rtc_sdp_remote_media_t *m, unsigned pt)
{
    t->ready = m && m->can_receive;
    t->receive_rtp = m && m->can_send && t->session->callbacks.on_rtp_packet && m->encoding[pt];
    t->receive_pli = t->ready && (m->pli[pt / 8] & (1u << (pt % 8)));
    t->rtp.payload_type = (uint8_t)pt;
}

void rtc_sdp_apply_answer(rtc_session_t *session, const rtc_sdp_remote_t *remote)
{
    size_t i = 0;
    for (rtc_track_t *t = session->tracks; t; t = t->next, ++i) {
        const rtc_sdp_remote_media_t *m = i < remote->media_count ? &remote->media[i] : NULL;
        int same_transport = m && (i == (size_t)remote->transport_index || m->bundled);
        if (m && (!same_transport || !usable_media(t, m) || (*m->mid && strcmp(t->mid, m->mid)) ||
                  !compatible_payload(t, m, t->preferred_pt, m->plaintext))) m = NULL;
        set_track(t, m, t->preferred_pt);
    }
}

void rtc_sdp_queue_candidates(rtc_session_t *session, const rtc_sdp_remote_t *remote)
{
    if (remote->transport_index < 0 || !session->ice_prepared) return;
    const rtc_sdp_remote_media_t *media = &remote->media[remote->transport_index];
    /* 仅收集 BUNDLE 所选传输的候选。其它媒体段可能绑定不同的远端端口。 */
    for (const char *line = media->attributes; line < media->end;) {
        size_t length = strcspn(line, "\r\n");
        if (length > 12 && length < 512 && !strncmp(line, "a=candidate:", 12)) {
            char candidate[512];
            memcpy(candidate, line + 12, length - 12);
            candidate[length - 12] = '\0';
            (void)rtc_ice_queue_candidate(session, candidate);
        } else if (length == 19 && !strncmp(line, "a=end-of-candidates", length)) {
            session->remote_candidates_ended = 1;
        }
        line += length;
        line += strspn(line, "\r\n");
    }
}

static int build_sdp(rtc_session_t *session, const rtc_sdp_remote_t *remote,
                     rtc_track_t *const tracks[], const uint8_t payloads[], size_t count,
                     size_t tag, char **sdp_out)
{
    sdp_builder_t builder = {0};
    int result;

    result = build_common_header(&builder);
    if (result != RTC_OK) goto fail;
    if (tag < count && (!remote || remote->media[tag].bundled)) {
        const char *mid = remote ? remote->media[tag].mid : tracks[tag]->mid;
        result = builder_append_format(&builder, "a=group:BUNDLE %s", mid);
        if (result != RTC_OK) goto fail;
        for (size_t i = 0; i < count; ++i) {
            if (!tracks[i] || i == tag) continue;
            mid = remote ? remote->media[i].mid : tracks[i]->mid;
            result = builder_append_format(&builder, " %s", mid);
            if (result != RTC_OK) goto fail;
        }
        result = builder_append(&builder, "\r\n");
        if (result != RTC_OK) goto fail;
    }
    result = builder_append_format(&builder,
        "a=ice-options:trickle\r\n"
        "a=ice-ufrag:%s\r\n"
        "a=ice-pwd:%s\r\n", session->ice_ufrag, session->ice_pwd);
    if (result != RTC_OK) goto fail;
    if (session->config.security_mode == RTC_SECURITY_DTLS_SRTP) {
        const char *pin = rtc_identity_fingerprint(session->context);
        if (!pin) { result = RTC_ESECURITY; goto fail; }
        const char *setup = remote ? (tag < count && remote->media[tag].dtls.setup == RTC_SETUP_ACTIVE ?
                                      "passive" : "active") : "actpass";
        result = builder_append_format(&builder, "a=fingerprint:sha-256 %s\r\na=setup:%s\r\n", pin, setup);
        if (result != RTC_OK) goto fail;
    }
    for (size_t i = 0; i < count; ++i) {
        const rtc_sdp_remote_media_t *media = remote ? &remote->media[i] : NULL;
        rtc_track_t *track = tracks[i];
        if (track) {
            unsigned pt = payloads[i];
            int send = !media || media->can_receive;
            int receive = session->callbacks.on_rtp_packet && (!media || media->can_send);
            int pli = session->callbacks.on_need_keyframe &&
                      (!media || (media->pli[pt / 8] & (1u << (pt % 8))));
            const char *profile = media ? media->profile :
                                  session->config.security_mode == RTC_SECURITY_PLAINTEXT ?
                                  "RTP/AVPF" : session->config.security_mode == RTC_SECURITY_PRESHARED_SRTP ?
                                  "RTP/SAVPF" : "UDP/TLS/RTP/SAVPF";
            result = append_media(&builder, track, media ? media->mid : track->mid,
                                  profile, pt, send, receive, pli);
        } else {
            result = builder_append_format(&builder, "m=%s 0 %s %s\r\nc=IN IP4 0.0.0.0\r\n",
                                           media->kind, media->profile, media->first_format);
            if (result == RTC_OK && media->mid[0])
                result = builder_append_format(&builder, "a=mid:%s\r\n", media->mid);
            if (result == RTC_OK) result = builder_append(&builder, "a=inactive\r\n");
            /* 保留一种原始编码描述。JSEP 对端可在识别拒绝段前先校验编码列表。 */
            if (result == RTC_OK && (media->secure || media->plaintext || media->preshared)) {
                unsigned long pt = strtoul(media->first_format, NULL, 10);
                if (pt <= 127) {
                    const char *map = payload_attribute(media, "a=rtpmap:", (unsigned)pt);
                    const char *fmtp = payload_attribute(media, "a=fmtp:", (unsigned)pt);
                    if (*map)
                        result = builder_append_format(&builder, "a=rtpmap:%lu %.*s\r\n", pt,
                                                       (int)strcspn(map, "\r\n"), map);
                    if (result == RTC_OK && *fmtp)
                        result = builder_append_format(&builder, "a=fmtp:%lu %.*s\r\n", pt,
                                                       (int)strcspn(fmtp, "\r\n"), fmtp);
                }
            }
            if (result == RTC_OK && media->rtcp_mux)
                result = builder_append(&builder, "a=rtcp-mux\r\n");
        }
        if (result == RTC_OK && (!remote || i == tag) && session->host_candidate[0] &&
            session->config.ice_policy != RTC_ICE_POLICY_RELAY)
            result = builder_append_format(&builder, "a=candidate:%s\r\n", session->host_candidate);
        if (result != RTC_OK) goto fail;
    }
    *sdp_out = builder.data;
    return RTC_OK;
fail:
    free(builder.data);
    return result;
}

int rtc_sdp_build_offer(rtc_session_t *session, char **sdp_out)
{
    rtc_track_t *tracks[RTC_SDP_MAX_MEDIA];
    uint8_t payloads[RTC_SDP_MAX_MEDIA];
    size_t count = 0;
    for (rtc_track_t *track = session->tracks; track; track = track->next) {
        tracks[count] = track;
        payloads[count++] = track->preferred_pt;
    }
    return build_sdp(session, NULL, tracks, payloads, count, 0, sdp_out);
}

static int select_payload(const rtc_track_t *track, const rtc_sdp_remote_media_t *media)
{
    if (!usable_media(track, media) ||
        (!media->can_receive && !(media->can_send && track->session->callbacks.on_rtp_packet))) return -1;
    if (compatible_payload(track, media, track->preferred_pt, media->plaintext)) return track->preferred_pt;
    int selected = -1;
    unsigned order = 256;
    for (unsigned pt = 0; pt < 128; ++pt) {
        if (media->payloads[pt] && media->payloads[pt] < order &&
            compatible_payload(track, media, pt, 0)) {
            order = media->payloads[pt];
            selected = (int)pt;
        }
    }
    return selected;
}

int rtc_sdp_build_answer(rtc_session_t *session, rtc_sdp_remote_t *remote, char **sdp_out)
{
    rtc_track_t *tracks[RTC_SDP_MAX_MEDIA] = {0};
    uint8_t payloads[RTC_SDP_MAX_MEDIA] = {0};
    size_t tag = remote->media_count;
    for (size_t i = 0; i < remote->media_count; ++i) {
        rtc_sdp_remote_media_t *media = &remote->media[i];
        /* 单传输端点只接受同一 BUNDLE 组，或单个无 BUNDLE 的媒体段。 */
        if ((remote->bundle_tag >= 0 && !media->bundled) ||
            (remote->bundle_tag < 0 && tag < remote->media_count)) continue;
        for (rtc_track_t *track = session->tracks; track; track = track->next) {
            if (track->requested_mid[0] && strcmp(track->requested_mid, media->mid)) continue;
            if (tracks[i] && tracks[i]->requested_mid[0]) continue;
            size_t j = 0;
            while (j < i && tracks[j] != track) ++j;
            if (j != i) continue;
            int pt = select_payload(track, media);
            if (pt < 0) continue;
            tracks[i] = track; /* 逆序链表的最后一个未绑定轨是宿主最早添加的轨。 */
            payloads[i] = (uint8_t)pt;
        }
        if (tracks[i] && (tag == remote->media_count ||
                          (media->bundled && media->bundled < remote->media[tag].bundled)))
            tag = i;
    }
    if (tag < remote->media_count) {
        const rtc_sdp_remote_media_t *media = &remote->media[tag];
        if (!media->ice.ufrag[0] || !media->ice.password[0]) return RTC_EPROTO;
        if (session->config.security_mode == RTC_SECURITY_DTLS_SRTP &&
            (!media->dtls.has_pin || !media->dtls.setup))
            return RTC_ESECURITY;
        if (session->dtls && (memcmp(session->remote_fingerprint, media->dtls.pin, 32) ||
            memcmp(&session->remote_ice, &media->ice, sizeof(media->ice)) ||
            session->dtls_client != (media->dtls.setup != RTC_SETUP_ACTIVE))) return RTC_ESTATE;
        strcpy(session->candidate_mid, media->mid[0] ? media->mid : "0");
        session->candidate_mline = (int)tag;
        session->remote_ice = media->ice;
        session->dtls_client = media->dtls.setup != RTC_SETUP_ACTIVE;
        memcpy(session->remote_fingerprint, media->dtls.pin, 32);
    }
    int rc = rtc_ice_prepare(session);
    if (!rc && tag < remote->media_count && !session->host_candidate[0])
        rc = rtc_ice_gather_host_candidates(session);
    if (rc) return rc;
    rc = build_sdp(session, remote, tracks, payloads, remote->media_count, tag, sdp_out);
    if (rc) return rc;
    for (rtc_track_t *track = session->tracks; track; track = track->next)
        set_track(track, NULL, track->preferred_pt);
    for (size_t i = 0; i < remote->media_count; ++i) {
        if (!tracks[i]) continue;
        set_track(tracks[i], &remote->media[i], payloads[i]);
        if (remote->media[i].mid[0]) strcpy(tracks[i]->mid, remote->media[i].mid);
    }
    if (tag == remote->media_count) memset(&session->remote_ice, 0, sizeof(session->remote_ice));
    remote->transport_index = tag < remote->media_count ? (int)tag : -1;
    return RTC_OK;
}

static int parse_credential(char *out, const char *value, size_t minimum)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t length = strlen(value);
    if (length < minimum || length > 256 || strspn(value, alphabet) != length) return RTC_EPROTO;
    memcpy(out, value, length + 1);
    return RTC_OK;
}

static int hex_digit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

/* 每一层独立解析，活动媒体可覆盖会话级默认值。BUNDLE 只接受同一传输身份。 */
static int parse_pin(rtc_sdp_dtls_t *dtls, const char *text)
{
    if (strncasecmp(text, "sha-256 ", 8)) return RTC_OK;
    text += 8;
    if (strlen(text) != 95 || dtls->has_pin) return RTC_EPROTO;
    for (size_t i = 0; i < 32; ++i) {
        int high = hex_digit(text[3*i]), low = hex_digit(text[3*i+1]);
        if (high < 0 || low < 0 || (i < 31 && text[3*i+2] != ':')) return RTC_EPROTO;
        dtls->pin[i] = (uint8_t)((high << 4) | low);
    }
    dtls->has_pin = 1;
    return RTC_OK;
}

int rtc_sdp_parse_remote(const char *sdp, rtc_sdp_remote_t *remote)
{
    char *copy;
    char *line;
    char *saveptr = NULL;
    rtc_ice_credentials_t defaults = {0};
    rtc_sdp_dtls_t default_dtls = {0};
    int result = RTC_OK, default_receive = 1, default_send = 1;
    const char *bundle = NULL;

    if (!sdp || !remote) return RTC_EINVAL;
    memset(remote, 0, sizeof(*remote));
    remote->bundle_tag = -1;
    remote->transport_index = -1;
    copy = strdup(sdp);
    if (!copy) return RTC_ENOMEM;
    for (line = strtok_r(copy, "\r\n", &saveptr);
         line; line = strtok_r(NULL, "\r\n", &saveptr)) {
        rtc_sdp_remote_media_t *section = remote->media_count ? &remote->media[remote->media_count - 1] : NULL;
        rtc_ice_credentials_t *creds = section ? &section->ice : &defaults;
        rtc_sdp_dtls_t *dtls = section ? &section->dtls : &default_dtls;
        if (!strncmp(line, "a=fingerprint:", 14)) {
            result = parse_pin(dtls, line + 14);
        } else if (!strncmp(line, "a=setup:", 8)) {
            if (dtls->setup) result = RTC_EPROTO;
            else if (!strcmp(line + 8, "active")) dtls->setup = RTC_SETUP_ACTIVE;
            else if (!strcmp(line + 8, "passive")) dtls->setup = RTC_SETUP_PASSIVE;
            else if (!strcmp(line + 8, "actpass")) dtls->setup = RTC_SETUP_ACTPASS;
            else result = RTC_EPROTO;
        } else if (strncmp(line, "a=ice-ufrag:", 12) == 0) {
            result = parse_credential(creds->ufrag, line + 12, 4);
        } else if (strncmp(line, "a=ice-pwd:", 10) == 0) {
            result = parse_credential(creds->password, line + 10, 22);
        } else if (!strcmp(line, "a=sendonly") || !strcmp(line, "a=recvonly") ||
                   !strcmp(line, "a=sendrecv") || !strcmp(line, "a=inactive")) {
            int allowed = !strcmp(line, "a=recvonly") || !strcmp(line, "a=sendrecv");
            int sending = !strcmp(line, "a=sendonly") || !strcmp(line, "a=sendrecv");
            if (remote->media_count) {
                remote->media[remote->media_count - 1].can_receive = allowed;
                remote->media[remote->media_count - 1].can_send = sending;
            } else {
                default_receive = allowed;
                default_send = sending;
            }
        } else if (remote->media_count && !strncmp(line, "a=rtpmap:", 9)) {
            char *end;
            long pt = strtol(line + 9, &end, 10);
            if (end != line + 9 && pt >= 0 && pt < 128 && *end == ' ') {
                char *name = end + 1;
                size_t n = strcspn(name, "/");
                for (int codec = RTC_CODEC_H264; name[n] == '/' && codec <= RTC_CODEC_OPUS; ++codec) {
                    const char *known = codec_name(codec);
                    if (strlen(known) == n && !strncasecmp(name, known, n))
                        remote->media[remote->media_count-1].encoding[pt] = (uint8_t)(codec + 1);
                }
            }
        } else if (remote->media_count && !strncmp(line, "a=rtcp-fb:", 10)) {
            uint8_t *pli = remote->media[remote->media_count - 1].pli;
            if (!strcmp(line + 10, "* nack pli")) memset(pli, 0xff, 16);
            else {
                char *end;
                long pt = strtol(line + 10, &end, 10);
                if (end != line + 10 && pt >= 0 && pt < 128 && !strcmp(end, " nack pli")) pli[pt / 8] |= 1u << (pt % 8);
            }
        } else if (section && !strncmp(line, "a=mid:", 6)) {
            if (section->mid[0] || !rtc_sdp_valid_mid(line + 6)) { result = RTC_EPROTO; break; }
            strcpy(section->mid, line + 6);
        } else if (!section && !strncmp(line, "a=group:BUNDLE ", 15)) {
            if (bundle) { result = RTC_EUNSUPPORTED; break; }
            bundle = line + 15;
        } else if (!section && !strcmp(line, "a=ice-lite")) {
            remote->ice_lite = 1;
        } else if (section && !strcmp(line, "a=bundle-only")) {
            section->bundle_only = 1;
        } else if (section && !strcmp(line, "a=rtcp-mux")) {
            section->rtcp_mux = 1;
        } else if (strncmp(line, "m=", 2) == 0) {
            if (section) section->end = sdp + (line - copy);
            if (remote->media_count >= RTC_SDP_MAX_MEDIA) { result = RTC_EPROTO; break; }
            rtc_sdp_remote_media_t *m = &remote->media[remote->media_count++];
            unsigned port;
            int offset = 0;
            if (sscanf(line, "m=%15s %u %31s %n", m->kind, &port, m->profile, &offset) != 3 ||
                port > 65535 || !offset || sscanf(line + offset, "%31s", m->first_format) != 1) {
                result = RTC_EPROTO;
                break;
            }
            m->attributes = sdp + (line - copy) + strlen(line);
            m->end = sdp + strlen(sdp);
            m->ice = defaults;
            m->port = port;
            m->media_type = !strcmp(m->kind, "audio") ? RTC_MEDIA_AUDIO : RTC_MEDIA_VIDEO;
            m->rejected = port == 0;
            m->can_receive = default_receive;
            m->can_send = default_send;
            m->secure = !strcmp(m->profile, "UDP/TLS/RTP/SAVPF") ||
                        !strcmp(m->profile, "TCP/TLS/RTP/SAVPF");
            m->plaintext = !strcmp(m->profile, "RTP/AVPF") || !strcmp(m->profile, "RTP/AVP");
            m->preshared = !strcmp(m->profile, "RTP/SAVPF");
            char *formats = line + offset, *end;
            unsigned order = 1;
            while (*formats) {
                long pt = strtol(formats, &end, 10);
                if (formats == end || pt < 0 || pt > 127) break;
                if (!m->payloads[pt]) m->payloads[pt] = (uint8_t)order++;
                formats = end;
            }
        }
        if (result != RTC_OK) break;
    }
    for (size_t i = 0; result == RTC_OK && i < remote->media_count; ++i) {
        rtc_sdp_remote_media_t *media = &remote->media[i];
        for (size_t j = 0; *media->mid && j < i; ++j)
            if (!strcmp(media->mid, remote->media[j].mid)) result = RTC_EPROTO;
    }
    int rank = 1;
    while (result == RTC_OK && bundle && *bundle) {
        bundle += strspn(bundle, " \t");
        if (!*bundle) break;
        size_t len = strcspn(bundle, " \t");
        size_t i = 0;
        while (i < remote->media_count &&
               (strlen(remote->media[i].mid) != len || strncmp(remote->media[i].mid, bundle, len))) ++i;
        if (i == remote->media_count || remote->media[i].bundled) { result = RTC_EPROTO; break; }
        remote->media[i].bundled = rank++;
        if (remote->bundle_tag < 0) remote->bundle_tag = (int)i;
        bundle += len;
    }
    free(copy);
    int transport = remote->bundle_tag;
    for (size_t i = 0; result == RTC_OK && i < remote->media_count; ++i) {
        rtc_sdp_remote_media_t *m = &remote->media[i];
        if (!m->dtls.has_pin && default_dtls.has_pin) {
            memcpy(m->dtls.pin, default_dtls.pin, sizeof(m->dtls.pin));
            m->dtls.has_pin = 1;
        }
        if (!m->dtls.setup) m->dtls.setup = default_dtls.setup;
        if (transport < 0 && !m->rejected && (m->secure || m->plaintext || m->preshared)) transport = (int)i;
    }
    if (result == RTC_OK && transport >= 0) {
        remote->transport_index = transport;
        remote->ice = remote->media[transport].ice;
        remote->dtls = remote->media[transport].dtls;
        for (size_t i = 0; i < remote->media_count; ++i) {
            rtc_sdp_remote_media_t *m = &remote->media[i];
            if (!m->bundled) continue;
            if (!m->ice.ufrag[0]) m->ice = remote->ice;
            if (!m->dtls.has_pin && remote->dtls.has_pin) {
                memcpy(m->dtls.pin, remote->dtls.pin, sizeof(m->dtls.pin));
                m->dtls.has_pin = 1;
            }
            if (!m->dtls.setup) m->dtls.setup = remote->dtls.setup;
        }
    }
    return remote->media_count ? result : RTC_EPROTO;
}
