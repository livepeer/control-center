# syntax=docker/dockerfile:1
FROM golang:1.27.5-bookworm AS api-build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY api/cmd ./api/cmd
COPY api/internal ./api/internal
COPY schema ./schema
COPY secrets ./secrets
COPY runtime ./runtime
ARG COMMIT=unknown
ARG RUNTIME_DIGEST
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    K3S_RELEASE="$(sed -nE "s/^K3S_VERSION='(v[0-9]+[.][0-9]+[.][0-9]+[+]k3s[0-9]+)'$/\1/p" runtime/bootstrap-livepeer.sh)" \
    && read -r K3S_IMAGE_RELEASE K3S_UPGRADE_IMAGE < runtime/config/k3s-upgrade-image \
    && test -n "$K3S_RELEASE" \
    && test "$K3S_RELEASE" = "$K3S_IMAGE_RELEASE" \
    && printf '%s\n' "$K3S_UPGRADE_IMAGE" | grep -Eq '^rancher/k3s-upgrade@sha256:[a-f0-9]{64}$' \
    && controlplane=github.com/livepeer/control-center/api/internal/controlplane \
    && CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w \
        -X ${controlplane}.buildRevision=${COMMIT} \
        -X ${controlplane}.buildK3sRelease=$K3S_RELEASE \
        -X ${controlplane}.buildK3sUpgradeImage=$K3S_UPGRADE_IMAGE \
        -X ${controlplane}.buildRuntimeDigest=${RUNTIME_DIGEST}" \
      -o /controlcenter ./api/cmd/controlcenter

FROM alpine:3.25 AS api
ARG COMMIT=unknown
LABEL org.opencontainers.image.revision=${COMMIT}
# The Alpine base image changes only with point releases, so take package
# fixes released since then. COMMIT differs per commit, so each commit's build
# runs this again; builds of the same commit (re-runs, publish) usually reuse
# it from the build cache.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates
COPY --from=api-build /controlcenter /usr/local/bin/controlcenter
USER 65532:65532
ENTRYPOINT ["controlcenter"]
CMD ["serve", "--config", "/etc/controlcenter/config.toml"]
