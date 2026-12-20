FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinel ./cmd/sentinel
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinel-worker ./cmd/sentinel-worker
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sentinelctl ./cmd/sentinelctl
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sentinel /sentinel
COPY --from=build /out/sentinel-worker /sentinel-worker
COPY --from=build /out/sentinelctl /sentinelctl
USER root
RUN mkdir -p /var/lib/sentinel/evidence && chown -R 65532:65532 /var/lib/sentinel
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/sentinel"]
