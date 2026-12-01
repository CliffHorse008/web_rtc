#include "rtc/rtc.h"
#include "core/rtc_internal.h"
#include "sdp/rtc_sdp.h"
#include "security/rtc_dtls.h"
#include "ice/rtc_ice.h"
#include "ice/rtc_ice_tcp.h"
#include "turn/rtc_turn.h"
#include "ice/rtc_srflx.h"
#include <mbedtls/platform_util.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

static char *copy_string(const char *value)
{
    if (!value) {
        return NULL;
    }
    return strdup(value);
}

static int copy_bytes(uint8_t **dst, const uint8_t *src, size_t size)
{
    *dst = NULL;
    if (size == 0) {
        return RTC_OK;
    }
    if (!src) {
        return RTC_EINVAL;
    }
    *dst = malloc(size);
    if (!*dst) {
        return RTC_ENOMEM;
    }
    memcpy(*dst, src, size);
    return RTC_OK;
}

static void drain_wakeup_fd(int fd)
{
    uint64_t value;
    while (read(fd, &value, sizeof(value)) == (ssize_t)sizeof(value)) {
    }
}

const char *rtc_get_version(void)
{
    return RTC_VERSION;
}

rtc_context_t *rtc_context_create(const rtc_context_config_t *config)
{
    rtc_context_t *context = calloc(1, sizeof(*context));
    struct epoll_event event;

    if (!context) {
        return NULL;
    }
    context->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    context->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (context->epoll_fd < 0 || context->wake_fd < 0) {
        if (context->wake_fd >= 0) close(context->wake_fd);
        if (context->epoll_fd >= 0) close(context->epoll_fd);
        free(context);
        return NULL;
    }
    if (config) {
        context->config = *config;
    }
    event.events = EPOLLIN;
    event.data.u64 = 0;
    if (epoll_ctl(context->epoll_fd, EPOLL_CTL_ADD, context->wake_fd, &event) != 0) {
        close(context->wake_fd);
        close(context->epoll_fd);
        free(context);
        return NULL;
    }
    return context;
}

void rtc_context_destroy(rtc_context_t *context)
{
    rtc_source_t *source;
    rtc_source_t *next_source;

    if (!context) {
        return;
    }
    rtc_log_write(context, 0, RTC_LOG_DEBUG, "context", "关闭 Context 并回收会话");
    while (context->sessions) {
        rtc_session_destroy(context->sessions);
    }
    source = context->sources;
    while (source) {
        next_source = source->next;
        free(source->id);
        free(source->name);
        free(source->codec_config);
        rtc_source_free_parameter_sets(source);
        free(source->fmtp);
        free(source);
        source = next_source;
    }
    for (size_t i = 0; i < context->ice_server_count; ++i) {
        free((char *)context->ice_servers[i].host);
    }
    free(context->ice_servers);
    free(context->stun_endpoints);
    rtc_identity_close(context);
    close(context->wake_fd);
    close(context->epoll_fd);
    free(context);
}

int rtc_context_run_once(rtc_context_t *context, int timeout_ms)
{
    struct epoll_event events[8];
    int count;
    int i;

    if (!context || timeout_ms < -1) {
        return RTC_EINVAL;
    }
    count = epoll_wait(context->epoll_fd, events, 8, timeout_ms);
    if (count < 0) {
        if (errno == EINTR) return RTC_EAGAIN;
        rtc_log_write(context, 0, RTC_LOG_ERROR, "epoll", "epoll_wait 失败 errno=%d", errno);
        return RTC_EIO;
    }
    for (i = 0; i < count; ++i) {
        uint64_t tag = events[i].data.u64;
        if (!tag) {
            drain_wakeup_fd(context->wake_fd);
            continue;
        }
        /* 前一个回调可能关闭其他会话，按编号查找仍存活的对象。 */
        for (rtc_session_t *s = context->sessions; s; s = s->next) {
            if (s->id != (tag >> RTC_EVENT_BITS)) continue;
            switch (tag & ((1u << RTC_EVENT_BITS) - 1)) {
            case RTC_EVENT_DTLS: rtc_dtls_tick(s); break;
            case RTC_EVENT_ICE_TCP: rtc_ice_tcp_event(s, events[i].events); break;
            case RTC_EVENT_ACCEPT: rtc_ice_tcp_accept(s); break;
            case RTC_EVENT_TURN_TCP: rtc_turn_stream_event(s, events[i].events); break;
            case RTC_EVENT_TURN: rtc_turn_tick(s); break;
            case RTC_EVENT_TIMER: rtc_ice_on_timer(s); break;
            case RTC_EVENT_GATHER: rtc_srflx_retry(s); break;
            case RTC_EVENT_UDP: rtc_ice_drain_socket(s); break;
            }
            break;
        }
    }
    return count;
}

void rtc_context_wakeup(rtc_context_t *context)
{
    uint64_t value = 1;
    if (context) {
        (void)write(context->wake_fd, &value, sizeof(value));
    }
}

int rtc_context_get_epoll_fd(rtc_context_t *context)
{
    return context ? context->epoll_fd : -1;
}

int rtc_context_set_ice_servers(
    rtc_context_t *context,
    const rtc_ice_server_t *servers,
    size_t server_count,
    rtc_turn_credential_cb credential_cb,
    void *user_data)
{
    rtc_ice_server_t *copy;
    size_t i;

    if (!context || (server_count && !servers)) {
        return RTC_EINVAL;
    }
    for (i = 0; i < server_count; ++i)
        if (!servers[i].host || !servers[i].host[0]) return RTC_EINVAL;
    copy = calloc(server_count, sizeof(*copy));
    if (server_count && !copy) {
        return RTC_ENOMEM;
    }
    for (i = 0; i < server_count; ++i) {
        copy[i] = servers[i];
        copy[i].host = copy_string(servers[i].host);
        if (!copy[i].host) {
            while (i > 0) {
                --i;
                free((char *)copy[i].host);
            }
            free(copy);
            return RTC_ENOMEM;
        }
    }
    struct sockaddr_in *endpoints;
    size_t endpoint_count;
    int rc = rtc_stun_resolve_servers(context, copy, server_count, &endpoints, &endpoint_count);
    if (rc != RTC_OK) {
        for (i = 0; i < server_count; ++i) free((char *)copy[i].host);
        free(copy);
        return rc;
    }
    for (i = 0; i < context->ice_server_count; ++i) {
        free((char *)context->ice_servers[i].host);
    }
    free(context->ice_servers);
    free(context->stun_endpoints);
    context->stun_endpoints = endpoints;
    context->stun_endpoint_count = endpoint_count;
    context->ice_servers = copy;
    context->ice_server_count = server_count;
    rtc_turn_configure(context);
    context->credential_cb = credential_cb;
    context->credential_user_data = user_data;
    rtc_log_write(context, 0, RTC_LOG_INFO, "ice", "更新服务配置 count=%zu stun_udp=%zu", server_count, endpoint_count);
    return RTC_OK;
}

int rtc_source_register(
    rtc_context_t *context,
    const rtc_source_config_t *config,
    rtc_source_t **source)
{
    rtc_source_t *item;
    int result;

    if (!context || !config || !source || !config->source_id) {
        return RTC_EINVAL;
    }
    if (context->config.max_sources) {
        size_t count = 0;
        for (rtc_source_t *existing = context->sources; existing; existing = existing->next) ++count;
        if (count >= context->config.max_sources) return RTC_EBUSY;
    }
    item = calloc(1, sizeof(*item));
    if (!item) {
        return RTC_ENOMEM;
    }
    item->context = context;
    item->id = copy_string(config->source_id);
    item->name = copy_string(config->source_name ? config->source_name : config->source_id);
    item->info.media_type = config->format.media_type;
    item->info.codec = config->format.codec;
    item->info.clock_rate = config->format.clock_rate;
    item->info.channels = config->format.channels;
    item->info.width = config->format.width;
    item->info.height = config->format.height;
    item->info.fps = config->format.fps;
    item->info.bitrate = config->format.bitrate;
    item->info.payload_type = config->format.payload_type;
    result = copy_bytes(&item->codec_config, config->format.codec_config,
                        config->format.codec_config_size);
    if (result != RTC_OK) {
        free(item->id);
        free(item->name);
        free(item);
        return result;
    }
    item->info.codec_config = item->codec_config;
    item->info.codec_config_size = config->format.codec_config_size;
    item->fmtp = copy_string(config->format.fmtp);
    item->info.fmtp = item->fmtp;
    if (!item->id || !item->name || (config->format.fmtp && !item->fmtp)) {
        free(item->id);
        free(item->name);
        free(item->codec_config);
        free(item->fmtp);
        free(item);
        return RTC_ENOMEM;
    }
    item->next = context->sources;
    context->sources = item;
    rtc_log_write(context, 0, RTC_LOG_DEBUG, "media", "注册媒体源 codec=%d clock_rate=%u",
                  item->info.codec, item->info.clock_rate);
    *source = item;
    return RTC_OK;
}

int rtc_source_unregister(rtc_source_t *source)
{
    rtc_source_t **cursor;
    if (!source || !source->context) {
        return RTC_EINVAL;
    }
    for (cursor = &source->context->sources; *cursor; cursor = &(*cursor)->next) {
        if (*cursor == source) {
            if (source->context->sessions) {
                rtc_session_t *session = source->context->sessions;
                while (session) {
                    rtc_track_t *track = session->tracks;
                    while (track) {
                        if (track->source == source) {
                            return RTC_EBUSY;
                        }
                        track = track->next;
                    }
                    session = session->next;
                }
            }
            *cursor = source->next;
            free(source->id);
            free(source->name);
            free(source->codec_config);
            rtc_source_free_parameter_sets(source);
            free(source->fmtp);
            free(source);
            return RTC_OK;
        }
    }
    return RTC_ENOTFOUND;
}

int rtc_source_get_info(rtc_source_t *source, rtc_source_info_t *info)
{
    if (!source || !info) {
        return RTC_EINVAL;
    }
    *info = source->info;
    return RTC_OK;
}

rtc_session_t *rtc_session_create(
    rtc_context_t *context,
    const rtc_session_config_t *config,
    const rtc_callbacks_t *callbacks)
{
    rtc_session_t *session;
    if (!context || !config || !callbacks || (unsigned)config->direct_tcp > RTC_ICE_TCP_PASSIVE ||
        (unsigned)config->role > RTC_ROLE_ANSWERER ||
        (unsigned)config->security_mode > RTC_SECURITY_DTLS_SRTP ||
        (config->direct_tcp && config->ice_policy == RTC_ICE_POLICY_RELAY) ||
        context->last_session_id == (UINT64_MAX >> RTC_EVENT_BITS)) {
        return NULL;
    }
#ifndef RTC_ENABLE_DTLS
    if (config->security_mode != RTC_SECURITY_PLAINTEXT) return NULL;
#endif
    if (context->config.max_sessions) {
        size_t count = 0;
        for (rtc_session_t *existing = context->sessions; existing; existing = existing->next) ++count;
        if (count >= context->config.max_sessions) return NULL;
    }
    session = calloc(1, sizeof(*session));
    if (!session) {
        return NULL;
    }
    uint8_t cname[RTC_STUN_TRANSACTION_ID_SIZE];
    if (rtc_stun_generate_transaction_id(cname)) { free(session); return NULL; }
    memcpy(session->rtcp_cname, "rtc-", 4);
    for (size_t i = 0; i < sizeof(cname); ++i)
        snprintf(session->rtcp_cname + 4 + 2*i, 3, "%02x", cname[i]);
    session->context = context;
    session->id = ++context->last_session_id;
    session->ice_fd = -1;
    session->check_timer_fd = -1;
    session->listen_fd = -1;
    session->gather_fd = -1;
    session->config = *config;
    session->ice_controlling = config->role == RTC_ROLE_OFFERER;
    session->callbacks = *callbacks;
    session->state = RTC_SESSION_NEW;
    session->stats.session_create_ms = rtc_now_ms();
    session->next = context->sessions;
    context->sessions = session;
    RTC_SESSION_LOG(session, RTC_LOG_INFO, "session", "创建会话 role=%s security=%d",
                    config->role == RTC_ROLE_OFFERER ? "offerer" : "answerer", config->security_mode);
    return session;
}

void rtc_session_close(rtc_session_t *session)
{
    rtc_track_t *track;
    rtc_track_t *next;
    if (!session || session->state == RTC_SESSION_CLOSED) {
        return;
    }
    rtc_ice_cleanup(session);
    track = session->tracks;
    while (track) {
        next = track->next;
        free(track->id);
        free(track);
        track = next;
    }
    session->tracks = NULL;
    free(session->local_sdp);
    free(session->remote_sdp);

    session->local_sdp = NULL;
    session->remote_sdp = NULL;
    rtc_session_transition(session, RTC_SESSION_CLOSED, "会话关闭");
}

void rtc_session_destroy(rtc_session_t *session)
{
    rtc_session_t **cursor;
    if (!session || !session->context) {
        return;
    }
    rtc_session_close(session);
    for (cursor = &session->context->sessions; *cursor; cursor = &(*cursor)->next) {
        if (*cursor == session) {
            *cursor = session->next;
            free(session);
            return;
        }
    }
}

int rtc_session_add_source_for_mid(
    rtc_session_t *session, rtc_source_t *source, const char *mid, rtc_track_t **track)
{
    rtc_track_t *item;
    char id[32];
    if (!session || !source || !track || source->context != session->context) {
        return RTC_EINVAL;
    }
    if (mid && (session->config.role != RTC_ROLE_ANSWERER || !rtc_sdp_valid_mid(mid)))
        return RTC_EINVAL;
    if (session->state != RTC_SESSION_NEW &&
        session->state != RTC_SESSION_WAITING_REMOTE_DESCRIPTION) {
        return RTC_ESTATE;
    }
    size_t count = 0;
    for (rtc_track_t *existing = session->tracks; existing; existing = existing->next) {
        if (mid && !strcmp(existing->requested_mid, mid)) return RTC_EBUSY;
        ++count;
    }
    if (count >= RTC_SDP_MAX_MEDIA ||
        (session->context->config.max_tracks_per_session &&
         count >= session->context->config.max_tracks_per_session)) return RTC_EBUSY;
    item = calloc(1, sizeof(*item));
    if (!item) {
        return RTC_ENOMEM;
    }
    snprintf(id, sizeof(id), "%s-%u", source->id, session->next_track_index);
    snprintf(item->mid, sizeof(item->mid), "%s%u",
             source->info.media_type == RTC_MEDIA_VIDEO ? "v" : "a",
             session->next_track_index++);
    item->id = copy_string(id);
    if (mid) strcpy(item->requested_mid, mid);
    if (!item->id) {
        free(item);
        return RTC_ENOMEM;
    }
    item->session = session;
    item->source = source;
    int rc = rtc_track_init_sender(item);
    if (rc != RTC_OK) {
        free(item->id);
        free(item);
        return rc;
    }
    strcpy(item->msid_stream_id, session->rtcp_cname);
    snprintf(item->msid_track_id, sizeof(item->msid_track_id), "track-%08x", item->rtp.ssrc);
    item->next = session->tracks;
    session->tracks = item;
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "media", "绑定媒体轨 mid=%s codec=%d clock_rate=%u",
                    item->mid, source->info.codec, source->info.clock_rate);
    *track = item;
    return RTC_OK;
}

int rtc_session_add_source(
    rtc_session_t *session, rtc_source_t *source, rtc_track_t **track)
{
    return rtc_session_add_source_for_mid(session, source, NULL, track);
}

int rtc_session_remove_track(rtc_session_t *session, rtc_track_t *track)
{
    rtc_track_t **cursor;
    if (!session || !track || track->session != session) {
        return RTC_EINVAL;
    }
    for (cursor = &session->tracks; *cursor; cursor = &(*cursor)->next) {
        if (*cursor == track) {
            *cursor = track->next;
            free(track->id);
            free(track);
            return RTC_OK;
        }
    }
    return RTC_ENOTFOUND;
}

int rtc_track_set_msid(rtc_track_t *track, const char *stream_id, const char *track_id)
{
    if (!track || (stream_id == NULL) != (track_id == NULL)) return RTC_EINVAL;
    rtc_session_t *session = track->session;
    if (session->local_sdp) return RTC_ESTATE;

    char default_track_id[sizeof("track-ffffffff")];
    if (!stream_id) {
        stream_id = session->rtcp_cname;
        snprintf(default_track_id, sizeof(default_track_id), "track-%08x", track->rtp.ssrc);
        track_id = default_track_id;
    } else if (!rtc_sdp_valid_msid(stream_id) || !rtc_sdp_valid_msid(track_id)) {
        return RTC_EINVAL;
    }

    for (const rtc_track_t *other = session->tracks; other; other = other->next) {
        if (other != track && !strcmp(other->msid_track_id, track_id)) return RTC_EBUSY;
    }
    strcpy(track->msid_stream_id, stream_id);
    strcpy(track->msid_track_id, track_id);
    return RTC_OK;
}

const char *rtc_track_get_id(rtc_track_t *track) { return track ? track->id : NULL; }
const char *rtc_track_get_mid(rtc_track_t *track) { return track ? track->mid : NULL; }
rtc_media_type_t rtc_track_get_media_type(rtc_track_t *track)
{
    return track ? track->source->info.media_type : RTC_MEDIA_VIDEO;
}
int rtc_track_request_keyframe(rtc_track_t *track)
{
    if (!track || !track->session) {
        return RTC_EINVAL;
    }
    if (track->session->callbacks.on_need_keyframe) {
        track->session->callbacks.on_need_keyframe(
            track, track->session->callbacks.user_data);
    }
    return RTC_OK;
}

int rtc_session_create_offer(rtc_session_t *session)
{
    char *sdp = NULL;
    int result;
    if (!session || session->config.role != RTC_ROLE_OFFERER) {
        return RTC_EINVAL;
    }
    if (session->pair_selected) return RTC_ESTATE;
    result = rtc_ice_prepare(session);
    if (result == RTC_OK && !session->host_candidate[0]) result = rtc_ice_gather_host_candidates(session);
    if (result != RTC_OK) return result;
    result = rtc_sdp_build_offer(session, &sdp);
    if (result != RTC_OK) {
        return result;
    }
    free(session->local_sdp);
    session->local_sdp = sdp;
    session->stats.local_description_ms = rtc_now_ms();
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "sdp", "本地 %s 已生成 bytes=%zu",
                    session->config.role == RTC_ROLE_OFFERER ? "Offer" : "Answer", strlen(sdp));
    rtc_session_transition(session, RTC_SESSION_GATHERING, "本地候选已收集");
    result = rtc_ice_check_pending(session);
    if (result != RTC_OK) return result;
    if (session->callbacks.on_local_description) {
        session->callbacks.on_local_description(
            session, RTC_SDP_OFFER, sdp, session->callbacks.user_data);
    }
    return RTC_OK;
}

static int apply_remote_description(rtc_session_t *session, rtc_sdp_type_t type,
                                     const char *sdp, const rtc_sdp_remote_t *remote)
{
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "sdp", "远端 %s 已解析 media=%zu",
                    type == RTC_SDP_OFFER ? "Offer" : "Answer", remote->media_count);
    if (session->state == RTC_SESSION_CLOSED) return RTC_ESTATE;
    if (type == RTC_SDP_ANSWER && !session->local_sdp) return RTC_ESTATE;
    if (session->remote_sdp && !strcmp(session->remote_sdp, sdp)) return RTC_OK;
    if (session->pair_selected && (type == RTC_SDP_OFFER ||
        memcmp(&session->remote_ice, &remote->ice, sizeof(remote->ice)))) return RTC_ESTATE;
    int client = 0;
    if (session->config.security_mode == RTC_SECURITY_DTLS_SRTP) {
        if (type == RTC_SDP_ANSWER && remote->transport_index >= 0 &&
            (!remote->dtls.has_pin || !remote->dtls.setup || remote->dtls.setup == RTC_SETUP_ACTPASS))
            return RTC_ESECURITY;
        if (type == RTC_SDP_ANSWER) {
            for (size_t i = 0; i < remote->media_count; ++i)
                if (!remote->media[i].rejected && !remote->media[i].secure) return RTC_ESECURITY;
        }
        client = remote->dtls.setup != RTC_SETUP_ACTIVE;
        /* 已经绑定的传输不可静默改换身份。新一代协商须先重启 ICE。 */
        if (session->dtls && (memcmp(session->remote_fingerprint, remote->dtls.pin, 32) ||
                              client != session->dtls_client)) return RTC_ESECURITY;
    }
    char *copy = strdup(sdp);
    if (!copy) return RTC_ENOMEM;
    if (session->remote_sdp && memcmp(&session->remote_ice, &remote->ice, sizeof(remote->ice))) {
        rtc_dtls_close(session);
        rtc_ice_cancel_check(session);
        session->nominated_peer.sin_family = 0;
        session->check_succeeded = 0;
        session->stats.ice_connected_ms = 0;
        session->remote_candidates_ended = 0;
        for (size_t i = 0; i < session->candidate_count; ++i) session->candidates[i].tried = 0;
    }
    free(session->remote_sdp);
    session->remote_sdp = copy;
    session->remote_ice = remote->ice;
    if (remote->ice_lite) session->ice_controlling = 1;
    session->dtls_client = client;
    memcpy(session->remote_fingerprint, remote->dtls.pin, 32);
    if (type == RTC_SDP_ANSWER) {
        rtc_sdp_apply_answer(session, remote);
        rtc_sdp_queue_candidates(session, remote);
    }
    if (session->pair_selected) return RTC_OK;
    if (type == RTC_SDP_OFFER) {
        rtc_session_transition(session, RTC_SESSION_WAITING_REMOTE_DESCRIPTION, "已设置远端 Offer");
    } else {
        rtc_session_transition(session, RTC_SESSION_CHECKING, "已设置远端 Answer");
    }
    return rtc_ice_check_pending(session);
}

int rtc_session_set_remote_description(
    rtc_session_t *session, rtc_sdp_type_t type, const char *sdp)
{
    if (!session || !sdp || (type != RTC_SDP_OFFER && type != RTC_SDP_ANSWER) ||
        ((type == RTC_SDP_ANSWER) != (session->config.role == RTC_ROLE_OFFERER))) return RTC_EINVAL;
    /* 协商工作区随本次操作分配，避免几十个媒体段占用嵌入式线程栈。 */
    rtc_sdp_remote_t *remote = malloc(sizeof(*remote));
    if (!remote) return RTC_ENOMEM;
    int result = rtc_sdp_parse_remote(sdp, remote);
    if (!result) result = apply_remote_description(session, type, sdp, remote);
    else RTC_SESSION_LOG(session, RTC_LOG_WARN, "sdp", "远端 SDP 解析失败 rc=%d", result);
    free(remote);
    return result;
}

int rtc_session_create_answer(rtc_session_t *session)
{
    char *sdp = NULL;
    int result;
    if (!session || session->config.role != RTC_ROLE_ANSWERER ||
        !session->remote_sdp) {
        return RTC_ESTATE;
    }
    rtc_sdp_remote_t *remote = malloc(sizeof(*remote));
    if (!remote) return RTC_ENOMEM;
    result = rtc_sdp_parse_remote(session->remote_sdp, remote);
    if (!result) result = rtc_sdp_build_answer(session, remote, &sdp);
    if (!result) rtc_sdp_queue_candidates(session, remote);
    free(remote);
    if (result != RTC_OK) {
        return result;
    }
    free(session->local_sdp);
    session->local_sdp = sdp;
    session->stats.local_description_ms = rtc_now_ms();
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "sdp", "本地 %s 已生成 bytes=%zu",
                    session->config.role == RTC_ROLE_OFFERER ? "Offer" : "Answer", strlen(sdp));
    if (!session->pair_selected)
        rtc_session_transition(session, RTC_SESSION_GATHERING, "本地候选已收集");
    result = rtc_ice_check_pending(session);
    if (result != RTC_OK) return result;
    if (session->callbacks.on_local_description) {
        session->callbacks.on_local_description(
            session, RTC_SDP_ANSWER, sdp, session->callbacks.user_data);
    }
    return RTC_OK;
}

int rtc_session_add_remote_candidate(
    rtc_session_t *session, const char *mid, int mline_index,
    const char *candidate)
{
    int result;
    (void)mid;
    if (!session || !candidate) return RTC_EINVAL;
    if (session->state == RTC_SESSION_FAILED && !session->ice_prepared) return RTC_ESTATE;
    result = rtc_ice_prepare(session);
    if (result != RTC_OK) return result;
    result = rtc_ice_add_remote_candidate(session, candidate);
    if (result != RTC_OK)
        RTC_SESSION_LOG(session, RTC_LOG_WARN, "ice", "远端候选检查启动失败 mline=%d rc=%d",
                        mline_index, result);
    return result;
}

int rtc_session_end_remote_candidates(rtc_session_t *session)
{
    if (!session) return RTC_EINVAL;
    if (session->state == RTC_SESSION_CLOSED) return RTC_ESTATE;
    session->remote_candidates_ended = 1;
    return rtc_ice_check_pending(session);
}

int rtc_session_restart_ice(rtc_session_t *session)
{
    int result;
    if (!session) return RTC_EINVAL;
    if (session->state == RTC_SESSION_CLOSED) return RTC_ESTATE;
    rtc_ice_cleanup(session);
    /* 新代次必须重新交换本地描述和远端凭证，旧候选不能提前触发握手。 */
    free(session->local_sdp);
    free(session->remote_sdp);
    session->local_sdp = session->remote_sdp = NULL;
    memset(&session->remote_ice, 0, sizeof(session->remote_ice));
    memset(session->remote_fingerprint, 0, sizeof(session->remote_fingerprint));
    session->stats.dtls_connected_ms = 0;
    session->candidate_mid[0] = '\0';
    session->candidate_mline = 0;
    session->ice_controlling = session->config.role == RTC_ROLE_OFFERER;
    result = rtc_ice_prepare(session);
    if (result != RTC_OK) return result;
    if (session->config.role == RTC_ROLE_OFFERER) result = rtc_ice_gather_host_candidates(session);
    if (result == RTC_OK) rtc_session_transition(session, RTC_SESSION_GATHERING, "本地候选已收集");
    return result;
}

int rtc_session_set_srtp_key(
    rtc_session_t *session, rtc_srtp_profile_t profile,
    const uint8_t *master_key, size_t master_key_size,
    const uint8_t *master_salt, size_t master_salt_size,
    const rtc_srtp_key_info_t *key_info)
{
    rtc_srtp_master_t tx;
    if (!master_key || !master_salt || master_key_size != sizeof(tx.key) ||
        master_salt_size != sizeof(tx.salt)) return RTC_EINVAL;
    memcpy(tx.key, master_key, sizeof(tx.key));
    memcpy(tx.salt, master_salt, sizeof(tx.salt));
    int rc = rtc_session_set_srtp_keys(session, profile, &tx, NULL, key_info);
    mbedtls_platform_zeroize(&tx, sizeof(tx));
    return rc;
}

#ifndef RTC_ENABLE_DTLS
int rtc_session_set_srtp_keys(rtc_session_t *session, rtc_srtp_profile_t profile,
                             const rtc_srtp_master_t *tx, const rtc_srtp_master_t *rx,
                             const rtc_srtp_key_info_t *key_info)
{
    (void)session; (void)profile; (void)tx; (void)rx; (void)key_info;
    return RTC_EUNSUPPORTED;
}
#endif

int rtc_session_get_stats(rtc_session_t *session, rtc_session_stats_t *stats)
{
    if (!session || !stats) {
        return RTC_EINVAL;
    }
    *stats = session->stats;
    return RTC_OK;
}
