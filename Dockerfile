# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=0.1.0-dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags "-s -w -X github.com/coldproofdev/coldproof/internal/cli.Version=${VERSION} -X github.com/coldproofdev/coldproof/internal/cli.Commit=${COMMIT} -X github.com/coldproofdev/coldproof/internal/cli.Date=${BUILD_DATE}" \
    -o /out/coldproof ./cmd/coldproof

FROM cgr.dev/chainguard/static:latest
COPY --from=build /out/coldproof /usr/bin/coldproof
USER nonroot:nonroot
ENTRYPOINT ["/usr/bin/coldproof"]
