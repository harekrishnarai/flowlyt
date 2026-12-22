# Base images are pinned by digest so the build is reproducible and cannot be
# repointed by whoever controls the tag. Flowlyt ships an UNPINNED_CONTAINER_IMAGE
# rule for exactly this, so its own image should comply.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS builder

WORKDIR /app

# Copy go.mod and go.sum files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

COPY cmd/ ./cmd/
COPY pkg/ ./pkg/
COPY skills/ ./skills/
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /flowlyt ./cmd/flowlyt

# Create a minimal container
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

RUN apk --no-cache add git ca-certificates && \
    addgroup -S flowlyt && adduser -S -G flowlyt flowlyt && \
    mkdir /workspace && chown flowlyt:flowlyt /workspace
COPY --from=builder /flowlyt /usr/local/bin/flowlyt
COPY --chown=flowlyt:flowlyt test/policies/ /etc/flowlyt/policies/
WORKDIR /workspace

# Switch to non-root user
USER flowlyt

# Set the entrypoint
ENTRYPOINT ["flowlyt"]

# Add labels for better container metadata
LABEL org.opencontainers.image.source="https://github.com/harekrishnarai/flowlyt"
LABEL org.opencontainers.image.description="Flowlyt security scanner for GitHub Actions, GitLab CI and agent configuration"
LABEL org.opencontainers.image.licenses="Apache-2.0"