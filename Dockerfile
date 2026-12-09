# SPDX-License-Identifier: GPL-3.0-or-later
# Multi-stage static Go build into a minimal scratch runtime image with CA certificates
# and timezone data, running as non-root UID 10072.
FROM docker.io/library/golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/headpit ./cmd/headpit \
 && printf 'headpit:x:10072:10072:headpit:/nonexistent:/usr/sbin/nologin\n' > /out/passwd \
 && printf 'headpit:x:10072:\n' > /out/group

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=build /out/passwd /etc/passwd
COPY --from=build /out/group /etc/group
COPY --from=build /out/headpit /usr/local/bin/headpit
USER 10072:10072
EXPOSE 3380
ENTRYPOINT ["/usr/local/bin/headpit"]
CMD ["serve", "-config", "/etc/headpit/config.yml"]
