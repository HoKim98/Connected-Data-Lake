FROM harbor.mobilex.kr/docker.io/indis26/lakehouse-q6-client@sha256:677c5d864cb38e8cf46b8c1e568de170b5eb4565763f66ff4f1a0764bbd5b2dd

USER 0
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        numactl \
        psmisc \
        s3cmd \
        sysstat \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["/usr/bin/env"]
