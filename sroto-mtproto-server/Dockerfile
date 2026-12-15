FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build pkg-config libssl-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Expect build context to include both sroto-mtproto-server/ and SRoto/
COPY SRoto/ ./SRoto/
COPY sroto-mtproto-server/ ./sroto-mtproto-server/
WORKDIR /src/sroto-mtproto-server
RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSRTO_DIR=../SRoto \
 && cmake --build build -j

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/sroto-mtproto-server/build/sroto-mtproto-server /usr/local/bin/sroto-mtproto-server
EXPOSE 7443
ENTRYPOINT ["/usr/local/bin/sroto-mtproto-server"]
