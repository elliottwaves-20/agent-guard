# Analysis image of the dynamic install analysis (scripts/_dynamic.py).
#
# Derived from ossf/package-analysis (Apache-2.0, LICENSE.package-analysis),
# commit 98cd1130815a3b5fb1cac44661ef93fa16da6962 (rel-38), cmd/analyze/Dockerfile.
# Changed by agent-guard: Go 1.27 instead of 1.26.3, Debian 13 instead of
# Ubuntu 22.04 (podman 5 with netavark and crun, no CNI file), runsc pinned from
# gVisor's signed APT repository with a checked key, Go modules with known
# vulnerabilities raised (OSV, 2026-11-29; checked-in go.mod/go.sum, built with
# -mod=readonly; the Go code of analyze is unchanged), no recommended packages
# (aardvark-dns too: the analysis network runs with --disable-dns), unused
# programs with outdated Go dependencies removed in the layer that installs them.
#
# Build context: the extracted rel-38 tree (fetch_rel38), plus the named context
# `imagefiles` = this directory. Every ARG comes from scripts/_pins.py
# (_dynamic.build_args); none has a default, so a missing pin fails the build.

ARG GOLANG_IMAGE
ARG DEBIAN_IMAGE

FROM ${GOLANG_IMAGE} AS build
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . ./
COPY --from=imagefiles go.mod go.sum ./
RUN go build -mod=readonly -o analyze ./cmd/analyze && \
    go build -mod=readonly -o worker ./cmd/worker

# Run stage (last stage = default target).

FROM ${DEBIAN_IMAGE}
ARG DEBIAN_VERSION
ARG GVISOR_VERSION
ARG GVISOR_KEY_SHA256

ENV DEBIAN_FRONTEND="noninteractive"
# The pinned digest must be the Debian point release named in the pins.
# catatonit: analyze runs `podman create --init`; without it podman exits 125.
# podman-testing (test helper) and rootlessport (rootless only; the analysis
# container runs as root) are unused programs with outdated Go dependencies
# (Grype, 2026-11-29), removed in this layer so their bytes leave the image.
RUN grep -Fqx "${DEBIAN_VERSION}" /etc/debian_version && \
    apt-get update && apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        nftables \
        iptables \
        iproute2 \
        podman \
        netavark \
        crun \
        conmon \
        catatonit && \
    rm -f /usr/libexec/podman/podman-testing /usr/libexec/podman/rootlessport && \
    rm -rf /var/lib/apt/lists/*

# gVisor from its signed APT repository; the key is byte-identical with
# https://gvisor.dev/archive.key and checked against its pinned sha256. The
# containerd shim and checkpoint gofer of the runsc package are unused (analyze
# calls runsc only through runsc_compat.sh) and removed in the same layer.
COPY --from=imagefiles gvisor.key /etc/apt/keyrings/gvisor.key
RUN echo "${GVISOR_KEY_SHA256}  /etc/apt/keyrings/gvisor.key" | sha256sum -c - && \
    chmod 644 /etc/apt/keyrings/gvisor.key && \
    echo "deb [signed-by=/etc/apt/keyrings/gvisor.key] https://storage.googleapis.com/gvisor/releases ${GVISOR_VERSION%%.*} main" > /etc/apt/sources.list.d/gvisor.list && \
    apt-get update && apt-get install -y --no-install-recommends runsc=${GVISOR_VERSION} && \
    runsc --version | grep -Fq "release-${GVISOR_VERSION}" && \
    rm -f /usr/bin/containerd-shim-runsc-v1 /usr/bin/gvisor-bin/checkpointgofer && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /src/analyze /usr/local/bin/analyze
COPY --from=build /src/worker /usr/local/bin/worker
COPY --from=build /src/tools/gvisor/runsc_compat.sh /usr/local/bin/runsc_compat.sh
# analyze still loads this file at start (internal/sandbox/init.go:33).
COPY --from=build /src/tools/network/iptables.rules /usr/local/etc/iptables.rules
RUN chmod 755 /usr/local/bin/runsc_compat.sh && \
    chmod 644 /usr/local/etc/iptables.rules
