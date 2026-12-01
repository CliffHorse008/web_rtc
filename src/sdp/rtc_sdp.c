#include "sdp/rtc_sdp.h"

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

static int append_media(sdp_builder_t *builder, rtc_track_t *track, int active)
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
    result = builder_append_format(builder, "a=%s\r\n", active ? "sendonly" : "inactive");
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
    if (format->media_type == RTC_MEDIA_VIDEO) {
        result = builder_append_format(builder, "a=rtcp-fb:%u nack\r\n", payload);
        if (result != RTC_OK) return result;
        result = builder_append_format(builder, "a=rtcp-fb:%u nack pli\r\n", payload);
    }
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

int rtc_sdp_allows_send(const rtc_track_t *track, const rtc_sdp_remote_t *remote, size_t index)
{
    if (index >= remote->media_count) return 0;
    const rtc_sdp_remote_media_t *media = &remote->media[index];
    return !media->rejected && media->can_receive && media->plaintext &&
           media->media_type == track->source->info.media_type &&
           (!media->mid[0] || !strcmp(media->mid, track->mid)) &&
           media->payloads[track->rtp.payload_type];
}

static int build_sdp(rtc_session_t *session, const rtc_sdp_remote_t *remote,
                     char **sdp_out)
{
    sdp_builder_t builder = {0};
    rtc_track_t *track;
    size_t index = 0;
    int result;
    int active;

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
    if (session->config.security_mode != RTC_SECURITY_PLAINTEXT) {
        result = builder_append(&builder,
            "a=fingerprint:sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00\r\n"
            "a=setup:actpass\r\n");
        if (result != RTC_OK) goto fail;
    }
    for (track = session->tracks; track; track = track->next, ++index) {
        active = 1;
        if (remote && (index >= remote->media_count || remote->media[index].rejected ||
                       remote->media[index].media_type != track->source->info.media_type)) {
            active = 0;
        }
        if (remote && session->config.security_mode == RTC_SECURITY_PLAINTEXT)
            active = rtc_sdp_allows_send(track, remote, index);
        result = append_media(&builder, track, active);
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

int rtc_sdp_parse_remote(const char *sdp, rtc_sdp_remote_t *remote)
{
    char *copy;
    char *line;
    char *saveptr = NULL;
    rtc_ice_credentials_t defaults = {0}, media = {0};
    int active = 0, result = RTC_OK, default_receive = 1;

    if (!sdp || !remote) return RTC_EINVAL;
    memset(remote, 0, sizeof(*remote));
    copy = strdup(sdp);
    if (!copy) return RTC_ENOMEM;
    for (line = strtok_r(copy, "\r\n", &saveptr);
         line; line = strtok_r(NULL, "\r\n", &saveptr)) {
        rtc_ice_credentials_t *creds = remote->media_count ? &media : &defaults;
        if (strncmp(line, "a=ice-ufrag:", 12) == 0) {
            result = parse_credential(creds->ufrag, line + 12, 4);
        } else if (strncmp(line, "a=ice-pwd:", 10) == 0) {
            result = parse_credential(creds->password, line + 10, 22);
        } else if (!strcmp(line, "a=sendonly") || !strcmp(line, "a=recvonly") ||
                   !strcmp(line, "a=sendrecv") || !strcmp(line, "a=inactive")) {
            int allowed = !strcmp(line, "a=recvonly") || !strcmp(line, "a=sendrecv");
            if (remote->media_count) remote->media[remote->media_count - 1].can_receive = allowed;
            else default_receive = allowed;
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
    return remote->media_count ? result : RTC_EPROTO;
}
