# syntax=docker/dockerfile:1

# Builder image pinned by digest: golang:1.27.5-alpine (multi-arch index).
# Dependabot keeps the tag and digest up to date.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
ARG VERSION=development
ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /app

# Download dependencies first; go.sum pins every module by hash.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .

# -mod=readonly: the build fails instead of changing dependencies.
# -trimpath: no local paths in the binary, for reproducible builds.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -X 'github.com/jonasvinther/medusa/cmd.Version=${VERSION}'" \
    -o /out/medusa .

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/medusa /medusa

# Fixed numeric non-root user, so Kubernetes runAsNonRoot can verify it.
USER 65532:65532
ENTRYPOINT ["/medusa"]
