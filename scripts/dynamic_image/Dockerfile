# Analysis image of the dynamic install analysis (scripts/_dynamic.py).
#
# Derived from ossf/package-analysis (Apache-2.0, LICENSE.package-analysis),
# commit 98cd1130815a3b5fb1cac44661ef93fa16da6962 (rel-38), cmd/analyze/Dockerfile.
# Changed by agent-guard: Go 1.27 instead of 1.26.3, Debian 13 instead of
# Ubuntu 22.04 (podman 5 with netavark and crun, no CNI file), runsc pinned from
# gVisor's signed APT repository with a checked key, Go modules with known
# vulnerabilities raised (OSV, 2026-11-29; the Go code of analyze is unchanged),
# no recommended packages, unused programs with outdated Go dependencies removed.
#
# Build context: the extracted rel-38 tree (fetch_rel38), plus the named context
# `imagefiles` = this directory. Every ARG comes from scripts/_pins.py
# (_dynamic.build_args); none has a default, so a missing pin fails the build.
# The stage `gomod` exports the raised go.mod/go.sum for the static sandbox.

ARG GOLANG_IMAGE
ARG DEBIAN_IMAGE

FROM ${GOLANG_IMAGE} AS build
RUN apt-get update && apt-get install -y libpcap-dev
WORKDIR /src
COPY . ./
RUN go get \
        github.com/gopacket/gopacket@v1.8.1 \
        golang.org/x/crypto@v0.59.0 \
        google.golang.org/grpc@v1.85.0 \
        github.com/go-jose/go-jose/v4@v4.1.9 \
        github.com/klauspost/compress@v1.20.5 \
        go.opentelemetry.io/otel@v1.47.0 \
        go.opentelemetry.io/otel/sdk@v1.47.0 \
        go.opentelemetry.io/otel/trace@v1.47.0 \
        golang.org/x/net@v0.63.0 \
        golang.org/x/text@v0.44.0 && \
    go mod tidy
RUN go build -o analyze ./cmd/analyze && go build -o worker ./cmd/worker

FROM scratch AS gomod
COPY --from=build /src/go.mod /src/go.sum /

# Run stage (last stage = default target).

FROM ${DEBIAN_IMAGE}
ARG GVISOR_VERSION
ARG GVISOR_KEY_SHA256

ENV DEBIAN_FRONTEND="noninteractive"
# catatonit: analyze runs `podman create --init`; without it podman exits 125.
RUN apt-get update && apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        nftables \
        iptables \
        iproute2 \
        podman \
        netavark \
        aardvark-dns \
        crun \
        conmon \
        catatonit

# gVisor from its signed APT repository; the key is byte-identical with
# https://gvisor.dev/archive.key and checked against its pinned sha256.
COPY --from=imagefiles gvisor.key /etc/apt/keyrings/gvisor.key
RUN echo "${GVISOR_KEY_SHA256}  /etc/apt/keyrings/gvisor.key" | sha256sum -c - && \
    chmod 644 /etc/apt/keyrings/gvisor.key && \
    echo "deb [signed-by=/etc/apt/keyrings/gvisor.key] https://storage.googleapis.com/gvisor/releases ${GVISOR_VERSION%%.*} main" > /etc/apt/sources.list.d/gvisor.list && \
    apt-get update && apt-get install -y runsc=${GVISOR_VERSION} && \
    runsc --version | grep -Fq "release-${GVISOR_VERSION}" && \
    rm -rf /var/lib/apt/lists/*

# Unused programs with outdated Go dependencies (Grype, 2026-11-29): the
# containerd shim and checkpoint gofer of the runsc package (analyze calls runsc
# only through runsc_compat.sh), podman-testing (test helper) and rootlessport
# (rootless only; the analysis container runs as root).
RUN rm -f /usr/bin/containerd-shim-runsc-v1 /usr/bin/gvisor-bin/checkpointgofer \
          /usr/libexec/podman/podman-testing /usr/libexec/podman/rootlessport

COPY --from=build /src/analyze /usr/local/bin/analyze
COPY --from=build /src/worker /usr/local/bin/worker
COPY --from=build /src/tools/gvisor/runsc_compat.sh /usr/local/bin/runsc_compat.sh
# analyze still loads this file at start (internal/sandbox/init.go:33).
COPY --from=build /src/tools/network/iptables.rules /usr/local/etc/iptables.rules
RUN chmod 755 /usr/local/bin/runsc_compat.sh && \
    chmod 644 /usr/local/etc/iptables.rules
