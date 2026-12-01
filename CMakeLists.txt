cmake_minimum_required(VERSION 3.16)

# 公共头文件同时供 CMake 和直接移植使用，版本号只在头文件维护。
set(RTC_PUBLIC_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/include/rtc/rtc.h")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${RTC_PUBLIC_HEADER}")
file(STRINGS "${RTC_PUBLIC_HEADER}" RTC_VERSION_DEFINITION REGEX "^#define RTC_VERSION \"[0-9]+[.][0-9]+[.][0-9]+\"$")
string(REGEX MATCH "[0-9]+[.][0-9]+[.][0-9]+" WEB_RTC_VERSION "${RTC_VERSION_DEFINITION}")
project(web_rtc VERSION "${WEB_RTC_VERSION}" LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(rtc STATIC src/media/rtc_receiver.c src/media/rtc_sender.c src/media/rtc_rtcp.c src/core/rtc_log.c src/rtc.c src/sdp/rtc_sdp.c src/stun/rtc_stun.c src/rtp/rtc_rtp.c src/ice/rtc_ice.c src/ice/rtc_check.c)
target_include_directories(rtc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(rtc PRIVATE _GNU_SOURCE)
target_link_libraries(rtc PRIVATE pthread)

# 将裁剪后的 mbedTLS 对象编入 librtc.a，宿主只需链接一个静态库。
set(MBEDTLS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/thirdparty/mbedtls)
target_sources(rtc PRIVATE
    src/core/rtc_tcp.c
    src/ice/rtc_ice_tcp.c
    src/ice/rtc_srflx.c
    src/stun/rtc_stun_auth.c
    ${MBEDTLS_ROOT}/library/md.c
    ${MBEDTLS_ROOT}/library/sha1.c
    ${MBEDTLS_ROOT}/library/platform_util.c
    ${MBEDTLS_ROOT}/library/constant_time.c)
target_include_directories(rtc PRIVATE ${MBEDTLS_ROOT}/include src/stun)
target_compile_definitions(rtc PRIVATE MBEDTLS_CONFIG_FILE="rtc_mbedtls_config.h")

option(RTC_ENABLE_TURN "编入设备侧 TURN/UDP、TURN/TCP 与长期凭证认证" ON)
if(RTC_ENABLE_TURN)
    target_compile_definitions(rtc PRIVATE RTC_ENABLE_TURN)
    target_sources(rtc PRIVATE src/turn/rtc_turn.c src/turn/rtc_turn_wire.c ${MBEDTLS_ROOT}/library/md5.c)
endif()

option(RTC_ENABLE_DTLS "编入 DTLS 1.2 与 SRTP 发送支持" ON)
if(RTC_ENABLE_DTLS)
    target_compile_definitions(rtc PRIVATE RTC_ENABLE_DTLS)
    target_sources(rtc PRIVATE src/security/rtc_dtls.c src/security/rtc_identity.c src/security/rtc_srtp.c
        src/security/rtc_media_keys.c)
    set(DTLS_MODULES
        aes asn1parse asn1write bignum bignum_core bignum_mod bignum_mod_raw
        block_cipher cipher cipher_wrap ecdh ecdsa ecp ecp_curves
        ecp_curves_new gcm oid pk pk_ecc pk_wrap pkparse
        pkwrite sha256 ssl_ciphersuites ssl_client ssl_msg ssl_tls ssl_tls12_client
        ssl_tls12_server x509 x509_create x509_crt x509write x509write_crt)
    foreach(module IN LISTS DTLS_MODULES)
        target_sources(rtc PRIVATE ${MBEDTLS_ROOT}/library/${module}.c)
    endforeach()
endif()

add_executable(rtc_smoke tests/rtc_smoke.c)
target_link_libraries(rtc_smoke PRIVATE rtc)

add_executable(rtc_stun_test tests/stun/rtc_stun_test.c)
target_include_directories(rtc_stun_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rtc_stun_test PRIVATE rtc)

add_executable(rtc_rtp_test tests/rtp/rtc_rtp_test.c)
target_include_directories(rtc_rtp_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rtc_rtp_test PRIVATE rtc)

add_executable(rtc_ice_loopback tests/ice_loopback.c)
target_link_libraries(rtc_ice_loopback PRIVATE rtc)


add_executable(rtc_media_loopback tests/media_loopback.c)
target_link_libraries(rtc_media_loopback PRIVATE rtc)

add_executable(rtc_stun_auth_test tests/stun/rtc_stun_auth_test.c)
target_include_directories(rtc_stun_auth_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rtc_stun_auth_test PRIVATE rtc)
target_include_directories(rtc_ice_loopback PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

enable_testing()
if(RTC_ENABLE_DTLS)
    add_executable(rtc_srtp_test tests/security/rtc_srtp_test.c)
    target_include_directories(rtc_srtp_test PRIVATE src src/stun ${MBEDTLS_ROOT}/include)
    target_compile_definitions(rtc_srtp_test PRIVATE RTC_ENABLE_DTLS MBEDTLS_CONFIG_FILE="rtc_mbedtls_config.h")
    if(RTC_ENABLE_TURN)
        target_compile_definitions(rtc_srtp_test PRIVATE RTC_ENABLE_TURN)
    endif()
    target_link_libraries(rtc_srtp_test PRIVATE rtc)
    add_test(NAME rtc_srtp_rollover COMMAND rtc_srtp_test)
    target_compile_definitions(rtc_smoke PRIVATE RTC_ENABLE_DTLS)
    add_test(NAME rtc_dtls_tcp_active_offer COMMAND rtc_ice_loopback active dtls)
    add_test(NAME rtc_dtls_tcp_passive_offer COMMAND rtc_ice_loopback passive dtls)
    add_test(NAME rtc_preshared_loopback COMMAND rtc_media_loopback preshared)
    add_test(NAME rtc_session_lifecycle COMMAND rtc_ice_loopback active dtls repeat)
endif()
add_test(NAME rtc_tcp_active_offer COMMAND rtc_ice_loopback active)
add_test(NAME rtc_tcp_passive_offer COMMAND rtc_ice_loopback passive)
add_test(NAME rtc_ice_candidate_consent COMMAND rtc_ice_loopback consent)
add_test(NAME rtc_tcp_backpressure COMMAND rtc_ice_loopback slow)
add_executable(rtc_srflx_test tests/stun/rtc_srflx_test.c)
target_include_directories(rtc_srflx_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rtc_srflx_test PRIVATE rtc)

foreach(target rtc_smoke rtc_media_loopback rtc_stun_auth_test rtc_stun_test rtc_rtp_test rtc_ice_loopback rtc_srflx_test)
    add_test(NAME ${target} COMMAND ${target})
endforeach()

add_executable(rtc_device_sender tests/coturn/device_sender.c)
target_link_libraries(rtc_device_sender PRIVATE rtc)
if(RTC_ENABLE_DTLS)
    add_executable(rtc_v1_device tests/coturn/v1_device.c)
    target_link_libraries(rtc_v1_device PRIVATE rtc)
endif()
