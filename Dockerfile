FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinel ./cmd/sentinel
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinel-worker ./cmd/sentinel-worker
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinelctl ./cmd/sentinelctl
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinel-notifier ./cmd/sentinel-notifier
RUN mkdir -p /out/evidence && chown 65532:65532 /out/evidence

#checkov:skip=CKV_DOCKER_2:Distroless runtime intentionally omits shell and HTTP client; health is monitored externally.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sentinel /sentinel
COPY --from=build /out/sentinel-worker /sentinel-worker
COPY --from=build /out/sentinelctl /sentinelctl
COPY --from=build /out/sentinel-notifier /sentinel-notifier
COPY --from=build --chown=65532:65532 /out/evidence /var/lib/sentinel/evidence
USER nonroot:nonroot
# Distroless runtime intentionally contains no shell or HTTP client for an in-image healthcheck.
EXPOSE 8080
ENTRYPOINT ["/sentinel"]
