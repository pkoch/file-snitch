FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    fuse3 \
    git \
    gnupg \
    libfuse3-dev \
    pass \
    pkg-config \
    python3 \
    sudo \
    xz-utils \
  && rm -rf /var/lib/apt/lists/*

RUN usermod -s /bin/bash ubuntu \
  && printf '%s\n' 'ubuntu ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/ubuntu \
  && chmod 0440 /etc/sudoers.d/ubuntu

WORKDIR /workspaces/file-snitch

COPY rust-toolchain.toml ./
COPY .devcontainer/scripts/setup.sh ./.devcontainer/scripts/setup.sh

USER ubuntu
ENV PATH="/home/ubuntu/.cargo/bin:${PATH}"
RUN ./.devcontainer/scripts/setup.sh --skip-packages
