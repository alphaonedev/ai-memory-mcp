# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# Pre-baked CI PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 container
# image for sharded `enterprise-fed` CI legs (#10833).
#
# PUBLISHED AS:
#   ghcr.io/alphaonedev/pg19-age17-pgvec10:pg19.0-age1.7.0-pgv1.0.0
#   (and pinned by immutable `@sha256:...` digest via vars.CI_PG19_IMAGE_REF).
#
# CERTIFIED DATA TIER SSOT:
# Every version literal arrives via `--build-arg` from the ONE single source of
# truth `deploy/docker-1461/provision/lib.sh` (PG_BASE_IMAGE digest-pinned,
# PG_MAJOR=19, PG_APT_VERSION=19.0-2.pgdg13+1, AGE_SOURCE_REPO,
# AGE_SOURCE_COMMIT=c6b043d1c8f4909331b9080d6640b487782fc958 plus upstream fix
# commit 06ce678d74210539705c77e2dc7c9fa861e2a331 applied and verified by
# apply_age_patch.py, PGVECTOR_APT_VERSION=1.0.0-1.pgdg13+1). Apache AGE 1.7.0,
# built from upstream PG19 branch commit c6b043d plus upstream fix commit
# 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no
# 1.7.0 release for PostgreSQL 19).
#
# Unlike `.github/Dockerfile.ci` (which also bundles Rust build deps + mold),
# this image contains ONLY the lightweight certified PostgreSQL 19 + AGE +
# pgvector service tier so hosted `ubuntu-latest` and self-hosted `f2` shards
# pull and start it in seconds with zero apt-mirror flakiness.
ARG PG_BASE_IMAGE
FROM ${PG_BASE_IMAGE} AS age-build

ARG PG_MAJOR
ARG PG_APT_VERSION
ARG AGE_SOURCE_REPO
ARG AGE_SOURCE_COMMIT

USER root

COPY --from=age-provision lib.sh apply_age_patch.py /age-provision/
COPY --from=age-provision patches/ /age-provision/patches/

RUN : "${PG_MAJOR:?}" "${PG_APT_VERSION:?}" "${AGE_SOURCE_REPO:?}" "${AGE_SOURCE_COMMIT:?}" \
 && apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
      "postgresql-${PG_MAJOR}=${PG_APT_VERSION}" \
      "postgresql-client-${PG_MAJOR}=${PG_APT_VERSION}" \
 && apt-get install -y --no-install-recommends \
      "postgresql-server-dev-${PG_MAJOR}=${PG_APT_VERSION}" \
      bison build-essential ca-certificates flex git python3 \
 && git init -q /src/age \
 && git -C /src/age remote add origin "${AGE_SOURCE_REPO}" \
 && git -C /src/age fetch -q --depth 1 origin "${AGE_SOURCE_COMMIT}" \
 && git -C /src/age checkout -q --detach FETCH_HEAD \
 && test "$(git -C /src/age rev-parse HEAD)" = "${AGE_SOURCE_COMMIT}" \
 && python3 /age-provision/apply_age_patch.py --ssot /age-provision/lib.sh --src /src/age \
 && make -C /src/age -j"$(nproc)" PG_CONFIG="/usr/lib/postgresql/${PG_MAJOR}/bin/pg_config" \
 && make -C /src/age install DESTDIR=/age-dist PG_CONFIG="/usr/lib/postgresql/${PG_MAJOR}/bin/pg_config" \
 && python3 /age-provision/apply_age_patch.py --ssot /age-provision/lib.sh --src /src/age --verify \
 && install -D -m 0644 /src/age/docker/docker-entrypoint-initdb.d/00-create-extension-age.sql \
      /age-dist/docker-entrypoint-initdb.d/00-create-extension-age.sql

ARG PG_BASE_IMAGE
FROM ${PG_BASE_IMAGE}

ARG PG_MAJOR
ARG PG_APT_VERSION
ARG PGVECTOR_APT_VERSION
ARG AGE_SOURCE_COMMIT

USER root

RUN : "${PG_MAJOR:?}" "${PG_APT_VERSION:?}" "${PGVECTOR_APT_VERSION:?}" \
 && apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
      "postgresql-${PG_MAJOR}=${PG_APT_VERSION}" \
      "postgresql-client-${PG_MAJOR}=${PG_APT_VERSION}" \
 && apt-get install -y --no-install-recommends \
      "postgresql-${PG_MAJOR}-pgvector=${PGVECTOR_APT_VERSION}" \
 && rm -rf /var/lib/apt/lists/* \
 && printf '%s\n' 'CREATE EXTENSION IF NOT EXISTS vector;' > /docker-entrypoint-initdb.d/01-create-extension-vector.sql \
 && chmod 0644 /docker-entrypoint-initdb.d/01-create-extension-vector.sql

COPY --from=age-build /age-dist/ /

LABEL org.opencontainers.image.source="https://github.com/alphaonedev/ai-memory-mcp"
LABEL org.opencontainers.image.description="ai-memory CI PostgreSQL service image (#10833): certified data tier postgres=19.0 age=1.7.0 (built from upstream PG19 branch commit c6b043d1c8f4909331b9080d6640b487782fc958 plus upstream fix commit 06ce678d74210539705c77e2dc7c9fa861e2a331, apache/age#2581, not a tagged Apache release) pgvector=1.0.0."
LABEL org.opencontainers.image.revision.age="${AGE_SOURCE_COMMIT}"

CMD ["postgres", "-c", "shared_preload_libraries=age", "-c", "max_connections=200"]
