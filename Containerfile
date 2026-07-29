# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Be ready for base image
FROM nvcr.io/nvidia/deepstream:6.4-triton-multiarch AS base

# Install dependencies
RUN apt-get update && apt-get install --reinstall -y \
    gstreamer1.0-libav \
    gstreamer1.0-pipewire \
    gstreamer1.0-plugins-bad \
    gstreamer1.0-plugins-base \
    gstreamer1.0-plugins-good \
    gstreamer1.0-plugins-ugly \
    gstreamer1.0-pulseaudio \
    libavcodec58 \
    libavutil56 \
    libdca0 \
    libde265-0 \
    libdvdnav4 \
    libdvdread8 \
    libfaad2 \
    # libflac12 \
    libmjpegutils-2.1-0 \
    libmp3lame0 \
    libmpeg2-4 \
    libmpeg2encpp-2.1-0 \
    libmpg123-0 \
    libopenblas0 \
    # libopenh264-7 \
    libvo-aacenc0 \
    libvpx7 \
    libx264-163 \
    libx265-199 \
    numactl \
    pipewire \
    # Cleanup
    && apt-get clean all \
    && rm -rf /var/lib/apt/lists/*

# Be ready for building
FROM base AS builder-base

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
    libopenblas-dev \
    libsasl2-dev \
    libssl-dev \
    libz-dev \
    libzstd-dev \
    # LLVM / wasmer
    clang-21 \
    libpolly-21-dev \
    llvm-21 \
    # Cleanup
    && apt-get clean all \
    && rm -rf /var/lib/apt/lists/*

# Install rust toolchain
RUN curl --proto '=https' --tlsv1.2 -sSf 'https://sh.rustup.rs' -o '/tmp/rustup.sh' \
    && chmod u+x '/tmp/rustup.sh' \
    && '/tmp/rustup.sh' -y \
    --component 'clippy,miri,rustfmt' \
    --default-toolchain 'nightly' \
    --profile 'default' \
    --target 'wasm32-wasip2' \
    # Cleanup
    && rm '/tmp/rustup.sh'

# Be ready for building gst-plugins-rs
FROM builder-base AS builder-gst

# Load source files
RUN git clone "https://gitlab.freedesktop.org/gstreamer/gst-plugins-rs.git" /src \
    --branch 'main'
WORKDIR /src

# Build it!
RUN \
    # Cache build outputs
    --mount=type=cache,target=/root/.cache \
    --mount=type=cache,target=/root/.cargo/git \
    --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target \
    # Activate the cargo environment
    source "${HOME}/.cargo/env" \
    # Create output directories
    && mkdir -p /out/gstreamer \
    # Build
    && cargo build --release --package 'gst-plugin-audiofx' \
    && find './target/release/' -maxdepth 1 -type f -name 'libgst*.so' -perm -a=x -print0 | xargs -0 -I {} mv {} /out/gstreamer

# Be ready for building workspace
FROM builder-base AS builder-workspace

# Load source files
ADD . /src
WORKDIR /src

# Build it!
ENV BLAS_INCLUDE_DIRS=""
ENV CMAKE_CUDA_ARCHITECTURES="75;80;86;90"
ENV CUDA_DOCKER_ARCH="all"
ENV CUDA_HOME="/usr/local/cuda"
ENV CUDACXX="${CUDA_HOME}/bin/nvcc"
RUN \
    # Cache build outputs
    --mount=type=cache,target=/root/.cache \
    --mount=type=cache,target=/root/.cargo/git \
    --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target \
    # Create a fake git repository
    git config --global init.defaultBranch 'ci' \
    && git init \
    # Activate the cargo environment
    && source "${HOME}/.cargo/env" \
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
COPY --from=builder-gst /out/gstreamer/*.so /usr/lib/x86_64-linux-gnu/gstreamer-1.0/
COPY --from=builder-workspace /src/LICENSE "/usr/share/licenses/wasm-direct/LICENSE"
COPY --from=builder-workspace /out/gstreamer/*.so /usr/lib/x86_64-linux-gnu/gstreamer-1.0/
COPY --from=builder-workspace /out/host/* /usr/local/bin/
COPY --from=builder-workspace /out/services /var/lib/wasm-direct/services

# Configure environment variables
ENV XDG_RUNTIME_DIR="/run/user/2000"

# Mark as executable
CMD [ "./wasm-direct", "gateway" ]
ENTRYPOINT [ "/usr/bin/env" ]
USER user
WORKDIR /usr/local/bin/
