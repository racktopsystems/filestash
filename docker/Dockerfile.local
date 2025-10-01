# STEP1: BUILD BACKEND
FROM golang:1.24.7 AS builder_backend
WORKDIR /home/filestash/
COPY . /home/filestash/
RUN apt-get update
RUN apt-get install -y curl make
RUN apt-get install -y libjpeg-dev libtiff-dev libpng-dev libwebp-dev libraw-dev libheif-dev libgif-dev libvips-dev
RUN make build_init
RUN make build_backend
RUN mkdir -p ./dist/data/state/config/ && \
    cp config/config.json ./dist/data/state/config/config.json

# STEP3: BUILD PROD IMAGE
FROM debian:stable-slim
LABEL maintainer="mickael@kerjean.me"
WORKDIR /app/
COPY --from=builder_backend /home/filestash/dist/ .
RUN apt-get update
RUN apt-get install -y --no-install-recommends apt-utils
RUN apt-get install -y curl ffmpeg libjpeg-dev libtiff-dev libpng-dev libwebp-dev libraw-dev libheif-dev libgif-dev
RUN useradd filestash
RUN chown -R filestash:filestash /app/
RUN find /app/data/ -type d -exec chmod 770 {} \; && \
    find /app/data/ -type f -exec chmod 760 {} \;
RUN chmod 730 /app/filestash 
RUN rm -rf /var/lib/apt/lists/*
RUN rm -rf /tmp/*

USER filestash
CMD ["/app/filestash"]
EXPOSE 8334