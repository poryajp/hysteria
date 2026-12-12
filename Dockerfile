FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

# GOPROXY is disabled by default, use:
# docker build --build-arg GOPROXY="https://goproxy.io" ...
# to enable GOPROXY.
ARG TARGETOS=linux
ARG TARGETARCH
ARG GOPROXY=""
ARG APP_VERSION="v2.14.0-custom"
ARG APP_COMMIT=""

ENV GOPROXY=${GOPROXY}

WORKDIR /src

# Download Go modules first for better layer caching
COPY core/go.mod core/go.sum ./core/
COPY extras/go.mod extras/go.sum ./extras/
COPY app/go.mod app/go.sum ./app/

WORKDIR /src/app
RUN go mod download

WORKDIR /src
COPY core/ ./core/
COPY extras/ ./extras/
COPY app/ ./app/

WORKDIR /src/app
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -o /go/bin/hysteria \
    -ldflags "-s -w -X github.com/apernet/hysteria/app/v2/cmd.appVersion=${APP_VERSION} -X github.com/apernet/hysteria/app/v2/cmd.appType=release -X github.com/apernet/hysteria/app/v2/cmd.appPlatform=${TARGETOS} -X github.com/apernet/hysteria/app/v2/cmd.appArch=${TARGETARCH} -X github.com/apernet/hysteria/app/v2/cmd.appCommit=${APP_COMMIT}" \
    .

# multi-stage builds to create the final image
FROM alpine AS dist

# set up nsswitch.conf for Go's "netgo" implementation
# - https://github.com/golang/go/blob/go1.9.1/src/net/conf.go#L194-L275
# - docker run --rm debian:stretch grep '^hosts:' /etc/nsswitch.conf
RUN if [ ! -e /etc/nsswitch.conf ]; then echo 'hosts: files dns' > /etc/nsswitch.conf; fi

# bash is used for debugging, tzdata is used to add timezone information.
# iptables and nftables are used to change firewall rules.
# Install ca-certificates to ensure no CA certificate errors.
#
# Do not try to add the "--no-cache" option when there are multiple "apk"
# commands, this will cause the build process to become very slow.
RUN set -ex \
    && apk upgrade \
    && apk add bash tzdata ca-certificates iptables nftables iproute2 \
    && rm -rf /var/cache/apk/*

COPY --from=builder /go/bin/hysteria /usr/local/bin/hysteria
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh && chmod +x /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
