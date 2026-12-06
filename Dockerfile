# SPDX-License-Identifier: GPL-3.0-or-later
# Multi-stage static Go build into a minimal scratch runtime image with CA certificates
# and timezone data, running as non-root UID 10072.
FROM docker.io/library/golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build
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
