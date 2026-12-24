# SPDX-License-Identifier: GPL-2.0-or-later
# Everything build.sh and test/smoke.sh need, on an arm64 or an x86-64 host.
FROM debian:trixie
RUN apt-get update -qq -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 \
  && apt-get install -y -qq --no-install-recommends \
      bc bison build-essential ca-certificates cpio curl flex gcc-aarch64-linux-gnu git \
      libc6-dev-arm64-cross libelf-dev libfdt-dev libglib2.0-dev libpixman-1-dev libslirp-dev libssl-dev \
      meson ninja-build patch pkg-config python3 python3-venv xz-utils \
  && rm -rf /var/lib/apt/lists/*
