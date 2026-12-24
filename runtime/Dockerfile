FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY schema ./schema
COPY secrets ./secrets
COPY runtime ./runtime
ARG VERSION
ARG COMMIT
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/livepeer/control-center/runtime/httpsource.Version=${VERSION} -X github.com/livepeer/control-center/runtime/httpsource.Commit=${COMMIT}" -o /livepeer-runtime ./runtime/cmd/livepeer-runtime
RUN tar -cf /host-components.tar -C runtime bootstrap-livepeer.sh config/traefik.yaml \
    config/runsc-gpu.toml config/runsc-gpu-video.toml \
    lib/components.sh lib/credentials.sh lib/gpu.sh lib/preflight.sh lib/record-version.sh lib/recovery.sh \
    gvisor/nvidia-drivers.json \
    manifests/flux/kustomization.yaml manifests/gvisor-smoke.yaml manifests/gpu-smoke.yaml

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /livepeer-runtime /usr/local/bin/livepeer-runtime
COPY --from=build /host-components.tar /usr/local/share/livepeer/host-components.tar
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/livepeer-runtime"]
