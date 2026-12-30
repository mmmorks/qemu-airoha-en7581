# SPDX-License-Identifier: GPL-2.0-or-later
# Everything build.sh and the scripts in test/ need, on an arm64 or an x86-64 host.
FROM debian:trixie-slim
RUN apt-get update -qq -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 \
  && apt-get install -y -qq --no-install-recommends \
      bc bison bzip2 ca-certificates cpio curl flex gcc gcc-aarch64-linux-gnu \
      libc6-dev libc6-dev-arm64-cross libelf-dev libfdt-dev libglib2.0-dev libpixman-1-dev libslirp-dev libssl-dev \
      bindgen clang libclang-rt-dev llvm rust-clippy rustc rustfmt \
      make meson ninja-build patch pkg-config python3 python3-venv xz-utils \
  && rm -rf /var/lib/apt/lists/* /usr/lib/llvm-*/lib/*.a   # clang's static libraries: bindgen loads the shared one
