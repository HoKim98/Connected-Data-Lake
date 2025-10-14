# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Be ready for base image
FROM nvcr.io/nvidia/deepstream:8.0-triton-multiarch AS base

# Install dependencies
RUN apt-get update && apt-get install --reinstall -y \
    gstreamer1.0-libav \
    gstreamer1.0-pipewire \
    gstreamer1.0-plugins-bad \
    gstreamer1.0-plugins-base \
    gstreamer1.0-plugins-good \
    gstreamer1.0-plugins-ugly \
    gstreamer1.0-pulseaudio \
    libdca0 \
    libde265-0 \
    libdvdnav4 \
    libdvdread8 \
    libfaad2 \
    libflac12 \
    libmjpegutils-2.1-0 \
    libmp3lame0 \
    libmpeg2-4 \
    libmpeg2encpp-2.1-0 \
    libmpg123-0 \
    libopenblas-dev \
    libopenh264-7 \
    libvo-aacenc0 \
    libvpx9 \
    libx264-164 \
    libx265-199 \
    numactl \
    pipewire \
    # Cleanup
    && apt-get clean all \
    && rm -rf /var/lib/apt/lists/*

# Be ready for building
FROM base AS builder

# Install build dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    ccache \
    cmake \
    libclang-dev \
    libges-1.0-dev \
    libgstreamer-plugins-base1.0-dev \
    libgstreamer1.0-dev \
    libgstrtspserver-1.0-dev \
    rustup \
    # Cleanup
    && apt-get clean all \
    && rm -rf /var/lib/apt/lists/*

# Install rust toolchain
RUN true \
    # Switch channel
    && rustup default nightly \
    && rustup target add 'wasm32-wasip2' \
    && rustup component add 'clippy' 'rustfmt' \
    # Cleanup
    && apt-get clean all \
    && rm -rf /var/lib/apt/lists/*

# Load source files
ADD . /src
WORKDIR /src

# Build it!
ENV BLAS_INCLUDE_DIRS=""
ENV CMAKE_CUDA_ARCHITECTURES="all-major"
ENV CUDA_HOME="/usr/local/cuda"
ENV CUDACXX="${CUDA_HOME}/bin/nvcc"
RUN \
    # Cache build outputs
    --mount=type=cache,target=/root/.cache \
    # --mount=type=cache,target=/src/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    # Create a fake git repository
    git config --global init.defaultBranch 'ci' \
    && git init \
    # Patch Cargo.toml
    && cat './Cargo.toml' | awk '/^\[patch\.crates-io\]$/{p=1;next} /^\[/{p=0} !p' >'./Cargo.patch.toml' \
    && cat './Cargo.ci.toml' >>'./Cargo.patch.toml' \
    && rm './Cargo.ci.toml' \
    && mv './Cargo.patch.toml' './Cargo.toml' \
    # Create output directories
    && mkdir -p \
    /out/gstreamer \
    /out/host \
    /out/services/s3 \
    # Build: gstreamer[plugins]
    && cargo build --package 'wasm-direct-gstreamer-plugins' --profile 'release' \
    && find './target/release/' -maxdepth 1 -type f -name 'libgst*.so' -perm -a=x -print0 | xargs -0 -I {} mv {} /out/gstreamer \
    # Build: host
    && cargo build --package 'wasm-direct' --profile 'release' \
    && find './target/release/' -maxdepth 1 -type f -perm -a=x -print0 | xargs -0 -I {} mv {} /out/host \
    # Build: services[s3]
    && cargo build --package 'wasm-direct-service-s3-*' --profile 'release' --target 'wasm32-wasip2' \
    && find './target/wasm32-wasip2/release/' -maxdepth 1 -type f -name 'wasm_direct_service_s3_*.wasm' -print0 | xargs -0 -I {} mv {} /out/services/s3

# Be ready for serving
FROM base AS server

# Create an user
RUN groupadd --gid "2000" "user" \
    && useradd --uid "2000" --gid "2000" \
    --shell "/bin/bash" --non-unique "user"

# Copy executable files
COPY --from=builder /src/LICENSE "/usr/share/licenses/wasm-direct/LICENSE"
COPY --from=builder /out/gstreamer/*.so /usr/lib/x86_64-linux-gnu/gstreamer-1.0/
COPY --from=builder /out/host/* /usr/local/bin/
COPY --from=builder /out/services /var/lib/wasm-direct/services

# Configure environment variables
RUN XDG_RUNTIME_DIR="/run/user/2000"

# Mark as executable
CMD [ "./wasm-direct", "gateway" ]
ENTRYPOINT [ "/usr/bin/env" ]
USER user
WORKDIR /usr/local/bin/
