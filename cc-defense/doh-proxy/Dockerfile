FROM golang:1.26.6-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /doh-proxy .

FROM scratch
COPY --from=build /doh-proxy /doh-proxy
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/doh-proxy"]
