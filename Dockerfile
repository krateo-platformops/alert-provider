# Build environment
# -----------------
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS builder
LABEL stage=builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

# Every non-test Go file of the main package: the build compiles the package, not one file.
COPY *.go ./
COPY apis/ apis/
COPY internal/ internal/

# Build
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /bin/alert-provider .

# Deployment environment
# ----------------------
FROM gcr.io/distroless/static:nonroot

COPY --from=builder /bin/alert-provider /bin/alert-provider

EXPOSE 8080

USER 65532:65532

ENTRYPOINT ["/bin/alert-provider"]
