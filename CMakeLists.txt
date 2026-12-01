cmake_minimum_required(VERSION 3.16)
project(web_rtc C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(rtc STATIC src/media/rtc_sender.c src/core/rtc_log.c src/rtc.c src/sdp/rtc_sdp.c src/stun/rtc_stun.c src/rtp/rtc_rtp.c src/ice/rtc_ice.c src/ice/rtc_check.c)
target_include_directories(rtc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(rtc PRIVATE _GNU_SOURCE)
target_link_libraries(rtc PRIVATE pthread)

# 将裁剪后的 mbedTLS 对象编入 librtc.a，宿主只需链接一个静态库。
set(MBEDTLS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/thirdparty/mbedtls)
target_sources(rtc PRIVATE
    src/ice/rtc_srflx.c
    src/stun/rtc_stun_auth.c
    ${MBEDTLS_ROOT}/library/md.c
    ${MBEDTLS_ROOT}/library/sha1.c
    ${MBEDTLS_ROOT}/library/platform_util.c
    ${MBEDTLS_ROOT}/library/constant_time.c)
target_include_directories(rtc PRIVATE ${MBEDTLS_ROOT}/include src/stun)
target_compile_definitions(rtc PRIVATE MBEDTLS_CONFIG_FILE="rtc_mbedtls_config.h")

option(RTC_ENABLE_TURN "编入设备侧 TURN/UDP 与长期凭证认证" ON)
if(RTC_ENABLE_TURN)
    target_compile_definitions(rtc PRIVATE RTC_ENABLE_TURN)
    target_sources(rtc PRIVATE src/turn/rtc_turn.c src/turn/rtc_turn_wire.c ${MBEDTLS_ROOT}/library/md5.c)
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
add_executable(rtc_srflx_test tests/stun/rtc_srflx_test.c)
target_include_directories(rtc_srflx_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rtc_srflx_test PRIVATE rtc)

foreach(target rtc_smoke rtc_media_loopback rtc_stun_auth_test rtc_stun_test rtc_rtp_test rtc_ice_loopback rtc_srflx_test)
    add_test(NAME ${target} COMMAND ${target})
endforeach()

add_executable(rtc_device_sender tests/coturn/device_sender.c)
target_link_libraries(rtc_device_sender PRIVATE rtc)
