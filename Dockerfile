FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /go-contact-endpoint .

# alpine instead of an empty image, so that the script action has a shell
FROM alpine:3
COPY --from=build /go-contact-endpoint /usr/local/bin/go-contact-endpoint
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["go-contact-endpoint"]
CMD ["-config", "/etc/go-contact-endpoint/config.yaml"]
