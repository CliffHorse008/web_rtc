#!/bin/sh
set -eu

# 只解包测试服务，不安装到系统。apt-get download 不需要 root 权限。
ROOT=${1:-build/coturn-root}
mkdir -p "$ROOT/debs"
PACKAGES="coturn libevent-core-2.1-7 libevent-extra-2.1-7 libevent-openssl-2.1-7 libevent-pthreads-2.1-7 libhiredis0.14 libmysqlclient21 libpq5"
TEMP="$ROOT/debs/download"
mkdir -p "$TEMP"
for package in $PACKAGES; do
    if ! find "$ROOT/debs" -maxdepth 1 -name "$package"'_*\.deb' -print -quit | grep -q .; then
        (cd "$TEMP" && apt-get download "$package")
        deb=$(find "$TEMP" -maxdepth 1 -name "$package"'_*\.deb' -print -quit)
        if [ -z "$deb" ]; then
            echo "未找到 $package 的 deb 包" >&2
            exit 1
        fi
        mv "$deb" "$ROOT/debs/"
    fi
done
for deb in "$ROOT"/debs/*.deb; do
    dpkg-deb --extract "$deb" "$ROOT"
done
printf '%s\n' "coturn 测试环境已解包到 $ROOT"
