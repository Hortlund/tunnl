# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.24 AS build
WORKDIR /src
RUN mkdir -p /out/data

# Keep module downloads in an exportable layer for fresh CI builders.
COPY go.mod go.sum ./
RUN go mod download

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=bind,source=cmd/tunnld,target=/src/cmd/tunnld \
    --mount=type=bind,source=internal,target=/src/internal \
    --mount=type=cache,id=tunnld-go-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -mod=readonly -trimpath \
    -ldflags="-s -w -X github.com/Hortlund/tunnl/internal/version.Version=${VERSION} -X github.com/Hortlund/tunnl/internal/version.Commit=${COMMIT} -X github.com/Hortlund/tunnl/internal/version.Date=${BUILD_DATE}" \
    -o /out/tunnld ./cmd/tunnld

FROM gcr.io/distroless/static-debian13:nonroot
COPY --link --from=build --chown=65532:65532 /out/data /data
COPY --link --from=build /out/tunnld /usr/local/bin/tunnld
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080/tcp 8443/tcp 8443/udp 9090/tcp
ENV TUNNL_DATABASE=/data/tunnl.db
HEALTHCHECK --interval=30s --timeout=5s --start-period=4m --start-interval=2s --retries=3 CMD ["/usr/local/bin/tunnld", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/tunnld"]
