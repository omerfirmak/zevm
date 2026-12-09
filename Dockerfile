# syntax=docker/dockerfile:1

FROM debian:bookworm-slim AS build

ARG ZIG_VERSION=0.17.0
# Zig's release signing key, from https://ziglang.org/download/
ARG ZIG_PUBKEY=RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U
# Empty means x86_64_v3 (AVX2) on x86_64 and baseline elsewhere.
ARG ZEVM_CPU=
ARG ZEVM_OPTIMIZE=ReleaseFast
ARG ZEVM_VERSION=unknown

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl xz-utils minisign \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) zig_arch=x86_64 ;; \
        aarch64) zig_arch=aarch64 ;; \
        *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    tarball="zig-${zig_arch}-linux-${ZIG_VERSION}.tar.xz"; \
    fetch() { curl -fsSL --retry 2 --retry-all-errors --retry-delay 2 --connect-timeout 10 "$@"; }; \
    mirrors="$(fetch https://ziglang.org/download/community-mirrors.txt | grep '^https://' || true)"; \
    urls="$(for m in ${mirrors}; do echo "${m}/${tarball}"; done | shuf) https://ziglang.org/download/${ZIG_VERSION}/${tarball}"; \
    ok=; \
    for url in ${urls}; do \
        rm -f /tmp/zig.tar.xz /tmp/zig.tar.xz.minisig; \
        if fetch "${url}?source=zevm-docker" -o /tmp/zig.tar.xz \
            && fetch "${url}.minisig?source=zevm-docker" -o /tmp/zig.tar.xz.minisig \
            && minisign -Vm /tmp/zig.tar.xz -x /tmp/zig.tar.xz.minisig -P "${ZIG_PUBKEY}" | grep -q "file:${tarball}"; then \
            ok=1; echo "fetched ${url}"; break; \
        fi; \
        echo "failed to fetch or verify ${url}" >&2; \
    done; \
    [ -n "${ok}" ]; \
    mkdir -p /opt/zig; \
    tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1; \
    rm /tmp/zig.tar.xz
ENV PATH="/opt/zig:${PATH}"

WORKDIR /src
COPY . .
RUN set -eux; \
    default_cpu=baseline; \
    if [ "$(uname -m)" = x86_64 ]; then default_cpu=x86_64_v3; fi; \
    zig build zevm -Doptimize=${ZEVM_OPTIMIZE} -Dcpu=${ZEVM_CPU:-$default_cpu} -Domit-frame-pointer=true -Dversion=${ZEVM_VERSION}

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/zevm zevm \
    && mkdir -p /data \
    && chown zevm:zevm /data

COPY --from=build /src/zig-out/bin/zevm /usr/local/bin/zevm

USER zevm
VOLUME ["/data"]
EXPOSE 30303/tcp 33034/udp 8545/tcp 8551/tcp 6060/tcp

ENTRYPOINT ["zevm"]
CMD ["--datadir", "/data"]
