# syntax=docker/dockerfile:1
# Multi-arch OSS container build for github.com/hanzoai/cloud
# (oci.hanzo.ai/hanzoai/cloud & ghcr.io/hanzoai/cloud).
#
# Slim layered multi-call architecture (HIP-0106):
#   - /cloud          host router with native in-process embedded plugins (Commerce
#                     statically linked once in-process, zero /commerce child PID) —
#                     TOP layer, changes per commit.
#   - /core           (~95 MB compressed) single shared-core multi-call binary for all
#                     spawned Eager + core local-dev subsystems (1x Go runtime/SDK/SQLite/k8s,
#                     zero 139x duplication) + relative symlinks /<app> -> core.
#                     Each non-embedded app runs in its own isolated OS process via fork/exec.
#   - /ext (optional) remaining lazy specialty subsystems: fetched progressively on-demand
#                     by SHA-256 via /etc/cloud/plugins.lock in the default slim image
#                     (FLEET=core), or baked in for air-gapped deploys (FLEET=full).
#   - Pure-Go CGO_ENABLED=0 links github.com/hanzoai/sqlite's pure-Go SQLCipher VFS
#     (-tags "sqlite_fts5 sqlite_math_functions") with zero C shared libraries.

ARG ALPINE_BASE=docker.io/library/alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
# FLEET=core (default): slim image (~105 MB) with core/eager apps offline + lazy apps on-demand via plugins.lock.
# FLEET=full:           air-gapped image (~200 MB) baking both /core and /ext offline.
ARG FLEET=core

ENV GOTOOLCHAIN=auto \
    GOENV=off \
    GOWORK=off \
    GOPROXY=https://proxy.golang.org,direct \
    GOSUMDB=sum.golang.org \
    GONOSUMDB=github.com/zap-proto/*,zap-proto.io/*,github.com/hanzoai/*,hanzo.ai/*,github.com/hanzozt/* \
    GOFLAGS=-mod=readonly \
    CGO_ENABLED=0

WORKDIR /src
COPY go.mod go.sum ./
RUN apk add --no-cache git
# These luxfi repos are private on GitHub and public on the forge; the module proxy
# does not serve their tags. Each is routed to the forge for this one command, by
# process environment: no credential, no global or system git config, no layer
# state. Enumerated from go.mod by probing each module with an empty environment.
# A module added later that is private on GitHub fails here with "could not read
# Username" and is added to this list. They are in sum.golang.org, so luxfi is not
# in GONOSUMDB.
RUN --mount=type=cache,id=cloud-gomod,target=/go/pkg/mod \
    GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_COUNT=11 \
    GIT_CONFIG_KEY_0=url.https://forge.hanzo.ai/luxfi/consensus.insteadOf GIT_CONFIG_VALUE_0=https://github.com/luxfi/consensus \
    GIT_CONFIG_KEY_1=url.https://forge.hanzo.ai/luxfi/corona.insteadOf GIT_CONFIG_VALUE_1=https://github.com/luxfi/corona \
    GIT_CONFIG_KEY_2=url.https://forge.hanzo.ai/luxfi/crypto.insteadOf GIT_CONFIG_VALUE_2=https://github.com/luxfi/crypto \
    GIT_CONFIG_KEY_3=url.https://forge.hanzo.ai/luxfi/dkg.insteadOf GIT_CONFIG_VALUE_3=https://github.com/luxfi/dkg \
    GIT_CONFIG_KEY_4=url.https://forge.hanzo.ai/luxfi/kms.insteadOf GIT_CONFIG_VALUE_4=https://github.com/luxfi/kms \
    GIT_CONFIG_KEY_5=url.https://forge.hanzo.ai/luxfi/lattice.insteadOf GIT_CONFIG_VALUE_5=https://github.com/luxfi/lattice \
    GIT_CONFIG_KEY_6=url.https://forge.hanzo.ai/luxfi/magnetar.insteadOf GIT_CONFIG_VALUE_6=https://github.com/luxfi/magnetar \
    GIT_CONFIG_KEY_7=url.https://forge.hanzo.ai/luxfi/math.insteadOf GIT_CONFIG_VALUE_7=https://github.com/luxfi/math \
    GIT_CONFIG_KEY_8=url.https://forge.hanzo.ai/luxfi/mlwe.insteadOf GIT_CONFIG_VALUE_8=https://github.com/luxfi/mlwe \
    GIT_CONFIG_KEY_9=url.https://forge.hanzo.ai/luxfi/pulsar.insteadOf GIT_CONFIG_VALUE_9=https://github.com/luxfi/pulsar \
    GIT_CONFIG_KEY_10=url.https://forge.hanzo.ai/luxfi/threshold.insteadOf GIT_CONFIG_VALUE_10=https://github.com/luxfi/threshold \
    go mod download

COPY . .
RUN --mount=type=cache,id=cloud-gomod,target=/go/pkg/mod \
    --mount=type=cache,id=cloud-gobuild,target=/root/.cache/go-build \
    set -eu; \
    mkdir -p /meta/etc/cloud /core-layer /ext-layer /links-layer; \
    printf 'root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n' > /meta/etc/passwd; \
    printf 'root:x:0:root\nnobody:x:65534:\nnonroot:x:65532:nonroot\n' > /meta/etc/group; \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
      -tags "sqlite_fts5 sqlite_math_functions" \
      -ldflags="-s -w" -o /meta/ ./cmd/kmsfetch ./plugin/smoke; \
    go run ./cmd/fleet -group core \
      -goos "${TARGETOS}" -goarch "${TARGETARCH}" -cgo 0 \
      -tags "sqlite_fts5 sqlite_math_functions" -ldflags="-s -w" \
      -o /core-layer/core -links /links-layer; \
    if [ "${FLEET}" = "full" ]; then \
      go run ./cmd/fleet -group ext \
        -goos "${TARGETOS}" -goarch "${TARGETARCH}" -cgo 0 \
        -tags "sqlite_fts5 sqlite_math_functions" -ldflags="-s -w" \
        -o /ext-layer/ext -links /links-layer; \
    fi; \
    if [ -s internal/pin/plugins.lock ]; then \
      cp internal/pin/plugins.lock /meta/etc/cloud/plugins.lock; \
    fi; \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
      -tags "sqlite_fts5 sqlite_math_functions" \
      -ldflags="-s -w -X hanzo.ai/cloud/sdk/env.version=${VERSION} -X hanzo.ai/cloud/sdk/env.revision=${REVISION}" \
      -o /cloud ./cmd/cloud; \
    touch -h -d @0 /cloud /meta/kmsfetch /meta/smoke /meta/etc/passwd /meta/etc/group /core-layer/core /links-layer/*; \
    [ ! -f /ext-layer/ext ] || touch -d @0 /ext-layer/ext; \
    [ ! -f /meta/etc/cloud/plugins.lock ] || touch -d @0 /meta/etc/cloud/plugins.lock

# ── runtime rootfs: distroless Alpine package closure (no shell, no apk) ───────
FROM ${ALPINE_BASE} AS rootfs
RUN set -eu; \
    apk add --no-cache --root /rootfs --initdb \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
      ca-certificates-bundle tzdata git tini alpine-release; \
    mkdir -p /rootfs/var/lib/cloud/run /rootfs/var/lib/cloud/plugins; \
    chown -R 65532:65532 /rootfs/var/lib/cloud; \
    test -s /rootfs/etc/ssl/certs/ca-certificates.crt; \
    test -x /rootfs/sbin/tini; \
    test -x /rootfs/usr/bin/git; \
    test -s /rootfs/etc/os-release; \
    test -s /rootfs/lib/apk/db/installed
RUN set -eu; \
    back="$(apk info --root /rootfs | grep -xE 'busybox|busybox-binsh|apk-tools|libapk2|ssl_client' || true)"; \
    [ -z "$back" ] || { echo "DISTROLESS-GATE FAIL: runtime rootfs pulled back $back"; exit 1; }; \
    [ ! -e /rootfs/bin/sh ] || { echo "DISTROLESS-GATE FAIL: /bin/sh is in runtime rootfs"; exit 1; }

# ── runtime: base image for `make local` (`cmd/pack` lays local binaries on top) ─
FROM rootfs AS shimmed
RUN set -eu; \
    apk add --no-cache --root /rootfs \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories gcompat; \
    [ ! -e /rootfs/bin/sh ] || { echo "LOCAL-RUNTIME FAIL: gcompat pulled a shell into runtime"; exit 1; }

FROM scratch AS runtime
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    CLOUD_LISTEN=:8080 \
    CLOUD_DATA_DIR=/var/lib/cloud \
    ZIP_RUNTIME_DIR=/var/lib/cloud/run \
    GOGC=20
COPY --link --from=shimmed /rootfs/ /

# ── release image (`docker build .`) ───────────────────────────────────────────
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/hanzoai/cloud" \
      org.opencontainers.image.title="Hanzo Cloud (OSS)" \
      org.opencontainers.image.description="Light-host ZAP plugin router and slim multi-call OSS Cloud fleet (HIP-0106)" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT"

ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    CLOUD_LISTEN=:8080 \
    CLOUD_DATA_DIR=/var/lib/cloud \
    ZIP_RUNTIME_DIR=/var/lib/cloud/run \
    GOGC=20

COPY --link --from=rootfs /rootfs/ /
COPY --link --from=build /meta/ /
COPY --link --from=build /core-layer/ /
COPY --link --from=build /ext-layer/ /
COPY --link --from=build /links-layer/ /
# Host LAST so per-commit VERSION/REVISION changes never invalidate lower layers.
COPY --link --from=build /cloud /cloud

EXPOSE 8080 9090 9653 9092 5672
USER 65532:65532
ENTRYPOINT ["/sbin/tini", "--", "/cloud"]
