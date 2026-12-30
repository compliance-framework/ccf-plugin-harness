# The image of the harness: /harness, /harness-policy, the tools of e2e/stack/tools.yaml in /tools, and the licences in /licences, whose README says what is missing.
# Two builds of one commit give the same files with the same times. Only linux: the programs of e2e/stack/tools.yaml are.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS base
# Build with the toolchain line of go.mod, and download it when this image's Go is older.
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

# A stage of its own, so that a change of the harness downloads no tool again.
FROM base AS tools
ARG TARGETARCH
COPY internal/tools internal/tools
COPY e2e/stack/tools.yaml e2e/stack/tools.yaml
RUN go run ./internal/tools/cmd e2e/stack/tools.yaml "$TARGETARCH" /out && cp e2e/stack/tools.yaml /out/tools.yaml

FROM base AS build
# policycheck is a module of its own, with OPA.
COPY policycheck/go.mod policycheck/go.sum policycheck/
RUN go -C policycheck mod download
COPY . .
ARG TARGETOS TARGETARCH
# The workflows give X.Y.Z, X.Y.Z-rcN, main-<sha7> or pr-<number>-<sha7>. A release is vX.Y.Z everywhere else.
ARG VERSION=dev
RUN set -eu; \
    case "$VERSION" in [0-9]*) version="v$VERSION" ;; *) version="$VERSION" ;; esac; \
    export GOOS="$TARGETOS" GOARCH="$TARGETARCH"; \
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o /out/harness ./cmd/harness; \
    go build -C policycheck -trimpath -ldflags "-s -w -X main.version=$version" -o /out/harness-policy ./harness-policy
# The licences of the modules in the two programs, by their path.
RUN set -eu; \
    copy() { go list -deps -f '{{with .Module}}{{if .Dir}}{{.Path}} {{.Dir}}{{end}}{{end}}' "$1" | sort -u | while read -r path dir; do \
      mkdir -p "/out/licences/modules/$path"; \
      find "$dir" -maxdepth 1 -type f \( -iname 'LICEN[SC]E*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) -exec install -m 0644 {} "/out/licences/modules/$path/" \; ; \
    done; }; \
    copy ./cmd/harness; \
    cd policycheck; copy ./harness-policy; cd ..; \
    mkdir -p /out/licences/go && install -m 0644 "$(go env GOROOT)/LICENSE" /out/licences/go/LICENSE; \
    install -m 0644 LICENSE /out/licences/harness

FROM base AS files
COPY --from=tools /out /out
COPY --from=build /out /out
RUN find /out -exec touch -h -d @0 {} +

# It has the CA certificates, and no shell. The user is 65532; another one can run it too, as `harness env` does.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=dev
LABEL org.opencontainers.image.title="ccf-plugin-harness" \
      org.opencontainers.image.description="Runs a CCF plugin against an emulator of its vendor's API, and judges every exchange by the vendor's published specification" \
      org.opencontainers.image.url="https://github.com/compliance-framework/ccf-plugin-harness" \
      org.opencontainers.image.source="https://github.com/compliance-framework/ccf-plugin-harness" \
      org.opencontainers.image.licenses="AGPL-3.0" \
      org.opencontainers.image.version="$VERSION"
COPY --from=files /out/ /
USER 65532:65532
ENTRYPOINT ["/harness"]
