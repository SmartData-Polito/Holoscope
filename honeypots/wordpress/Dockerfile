FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /wordpress .

# The experiment gives the persona as a volume at /persona.
FROM scratch
COPY --from=build /wordpress /wordpress
USER 65534:65534
ENV GOMEMLIMIT=64MiB
EXPOSE 8080 8443
ENTRYPOINT ["/wordpress"]
