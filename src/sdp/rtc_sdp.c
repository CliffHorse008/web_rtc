#include "sdp/rtc_sdp.h"
#include "security/rtc_dtls.h"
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

static int append_media(sdp_builder_t *builder, rtc_track_t *track, int send, int receive, int pli)
{
    rtc_source_info_t *format = &track->source->info;
    const char *encoding = codec_name(format->codec);
    const char *media = media_name(format->media_type);
    uint8_t payload = track->rtp.payload_type;
    int result;

    if (!encoding) {
        return RTC_EUNSUPPORTED;
    }
    result = builder_append_format(builder, "m=%s 9 %s %u\r\nc=IN IP4 0.0.0.0\r\n", media,
                                   track->session->config.security_mode == RTC_SECURITY_PLAINTEXT ?
                                   "RTP/AVPF" : "UDP/TLS/RTP/SAVPF", payload);
    if (result != RTC_OK) return result;
    result = builder_append_format(builder, "a=mid:%s\r\n", track->mid);
    if (result != RTC_OK) return result;
    result = builder_append_format(builder, "a=%s\r\n", send ? (receive ? "sendrecv" : "sendonly") : (receive ? "recvonly" : "inactive"));
    if (result != RTC_OK) return result;
    result = builder_append(builder, "a=rtcp-mux\r\n");
    if (result != RTC_OK) return result;
    if (format->media_type == RTC_MEDIA_AUDIO) {
        result = builder_append_format(builder, "a=rtpmap:%u %s/%u/%u\r\n",
                                       payload, encoding, format->clock_rate,
                                       format->channels ? format->channels : 2);
    } else {
        result = builder_append_format(builder, "a=rtpmap:%u %s/%u\r\n",
                                       payload, encoding,
                                       format->clock_rate ? format->clock_rate : 90000);
    }
    if (result != RTC_OK) return result;
    if (format->fmtp && format->fmtp[0]) {
        result = builder_append_format(builder, "a=fmtp:%u %s\r\n", payload, format->fmtp);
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
        "a=group:BUNDLE");
}

static int append_bundle_mids(sdp_builder_t *builder, rtc_session_t *session)
{
    rtc_track_t *track;
    int result;
    for (track = session->tracks; track; track = track->next) {
        result = builder_append_format(builder, " %s", track->mid);
        if (result != RTC_OK) return result;
    }
    return builder_append(builder, "\r\n");
}

static int media_matches(const rtc_track_t *track, const rtc_sdp_remote_t *remote, size_t index)
{
    if (index >= remote->media_count) return 0;
    const rtc_sdp_remote_media_t *media = &remote->media[index];
    return !media->rejected &&
           (track->session->config.security_mode == RTC_SECURITY_DTLS_SRTP ? media->secure : media->plaintext) &&
           media->media_type == track->source->info.media_type &&
           (!media->mid[0] || !strcmp(media->mid, track->mid)) &&
           media->payloads[track->rtp.payload_type];
}

void rtc_sdp_apply_tracks(rtc_session_t *session, const rtc_sdp_remote_t *remote)
{
    size_t i = 0;
    for (rtc_track_t *t = session->tracks; t; t = t->next, ++i) {
        int match = media_matches(t, remote, i);
        t->ready = match && remote->media[i].can_receive;
        t->receive_rtp = match && session->callbacks.on_rtp_packet && remote->media[i].can_send &&
                         remote->media[i].encoding[t->rtp.payload_type] == (unsigned)t->source->info.codec + 1;
        t->receive_pli = t->ready && (remote->media[i].pli[t->rtp.payload_type / 8] & (1u << (t->rtp.payload_type % 8)));
    }
}

static int build_sdp(rtc_session_t *session, const rtc_sdp_remote_t *remote,
                     char **sdp_out)
{
    sdp_builder_t builder = {0};
    rtc_track_t *track;
    size_t index = 0;
    int result;


    if (!session || !sdp_out) return RTC_EINVAL;
    result = build_common_header(&builder);
    if (result != RTC_OK) goto fail;
    result = append_bundle_mids(&builder, session);
    if (result != RTC_OK) goto fail;
    result = builder_append_format(&builder,
        "a=ice-options:trickle\r\n"
        "a=ice-ufrag:%s\r\n"
        "a=ice-pwd:%s\r\n", session->ice_ufrag, session->ice_pwd);
    if (result != RTC_OK) goto fail;
    if (session->config.security_mode == RTC_SECURITY_DTLS_SRTP) {
        const char *pin = rtc_identity_fingerprint(session->context);
        if (!pin) { result = RTC_ESECURITY; goto fail; }
        const char *setup = remote ? (session->dtls_client ? "active" : "passive") : "actpass";
        result = builder_append_format(&builder, "a=fingerprint:sha-256 %s\r\na=setup:%s\r\n", pin, setup);
        if (result != RTC_OK) goto fail;
    } else if (session->config.security_mode != RTC_SECURITY_PLAINTEXT) {
        result = RTC_EUNSUPPORTED;
        goto fail;
    }
    for (track = session->tracks; track; track = track->next, ++index) {
        int send = !remote || track->ready;
        int receive = remote ? track->receive_rtp : session->callbacks.on_rtp_packet != NULL;
        int pli = session->callbacks.on_need_keyframe && (!remote || track->receive_pli);
        result = append_media(&builder, track, send, receive, pli);
        if (result == RTC_OK && index == 0 && session->host_candidate[0])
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
    return build_sdp(session, NULL, sdp_out);
}

int rtc_sdp_build_answer(rtc_session_t *session,
                         const rtc_sdp_remote_t *remote,
                         char **sdp_out)
{
    if (!remote) return RTC_EINVAL;
    return build_sdp(session, remote, sdp_out);
}

/* 当前所有启用的媒体共用一个传输。媒体级 ICE 属性覆盖会话级默认值。 */
static int save_transport(const rtc_ice_credentials_t *credentials, rtc_sdp_remote_t *remote)
{
    if (!credentials->ufrag[0] || !credentials->password[0]) return RTC_EPROTO;
    if (remote->ice.ufrag[0] && (strcmp(remote->ice.ufrag, credentials->ufrag) ||
        strcmp(remote->ice.password, credentials->password))) return RTC_EUNSUPPORTED;
    remote->ice = *credentials;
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
    rtc_ice_credentials_t defaults = {0}, media = {0};
    rtc_sdp_dtls_t default_dtls = {0};
    int active = 0, result = RTC_OK, default_receive = 1, default_send = 1;

    if (!sdp || !remote) return RTC_EINVAL;
    memset(remote, 0, sizeof(*remote));
    copy = strdup(sdp);
    if (!copy) return RTC_ENOMEM;
    for (line = strtok_r(copy, "\r\n", &saveptr);
         line; line = strtok_r(NULL, "\r\n", &saveptr)) {
        rtc_ice_credentials_t *creds = remote->media_count ? &media : &defaults;
        rtc_sdp_dtls_t *dtls = remote->media_count ? &remote->media[remote->media_count - 1].dtls : &default_dtls;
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
        } else if (remote->media_count && !strncmp(line, "a=mid:", 6)) {
            rtc_sdp_remote_media_t *m = &remote->media[remote->media_count - 1];
            if (strlen(line + 6) >= sizeof(m->mid)) { result = RTC_EPROTO; break; }
            strcpy(m->mid, line + 6);
        } else if (strncmp(line, "m=", 2) == 0) {
            if (active && (result = save_transport(&media, remote)) != RTC_OK) break;
            media = defaults;
            char kind[16], profile[32];
            int port, offset = 0;
            if (remote->media_count >= RTC_SDP_MAX_MEDIA ||
                sscanf(line, "m=%15s %d %31s %n", kind, &port, profile, &offset) != 3) {
                free(copy);
                return RTC_EPROTO;
            }
            remote->media[remote->media_count].media_type =
                strcmp(kind, "audio") == 0 ? RTC_MEDIA_AUDIO : RTC_MEDIA_VIDEO;
            remote->media[remote->media_count].rejected = (port == 0);
            rtc_sdp_remote_media_t *m = &remote->media[remote->media_count];
            m->can_receive = default_receive;
            m->can_send = default_send;
            m->secure = !strcmp(profile, "UDP/TLS/RTP/SAVPF");
            m->plaintext = !strcmp(profile, "RTP/AVPF") || !strcmp(profile, "RTP/AVP");
            char *formats = line + offset, *end;
            while (*formats) {
                long pt = strtol(formats, &end, 10);
                if (formats == end || pt < 0 || pt > 127) break;
                m->payloads[pt] = 1;
                formats = end;
            }
            active = port != 0;
            remote->media_count++;
        }
        if (result != RTC_OK) break;
    }
    free(copy);
    if (result == RTC_OK && active) result = save_transport(&media, remote);
    for (size_t i = 0; result == RTC_OK && i < remote->media_count; ++i) {
        rtc_sdp_remote_media_t *m = &remote->media[i];
        if (m->rejected || !m->secure) continue;
        rtc_sdp_dtls_t effective = m->dtls.has_pin ? m->dtls : default_dtls;
        effective.setup = m->dtls.setup ? m->dtls.setup : default_dtls.setup;
        if (!effective.has_pin || !effective.setup ||
            (remote->dtls.has_pin && (memcmp(remote->dtls.pin, effective.pin, 32) ||
                                      remote->dtls.setup != effective.setup))) return RTC_ESECURITY;
        remote->dtls = effective;
    }
    return remote->media_count ? result : RTC_EPROTO;
}
