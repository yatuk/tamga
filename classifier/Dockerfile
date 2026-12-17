# The classifier is its own small image on purpose. It sits on the proxy's
# decision path, so it must not share a process with the analyzer's heavy,
# asynchronous work, and it needs a tokenizer and a model runtime that the
# analyzer does not install.
#
# The injection model is baked in at TAMGA_CLASSIFIER_BUILTIN_MODEL_DIR, so
# nothing is downloaded when the service starts. It is fetched here, at
# build, file by file at the revision and with the SHA-256 that
# model/files.txt pins; a wrong hash fails the build. A model mounted at
# TAMGA_CLASSIFIER_MODEL_DIR wins over it; an empty or missing mount falls
# back to it. Build with --build-arg TAMGA_CLASSIFIER_MODEL=none for an image
# without it (the service then needs a mounted model).
#
# The optional model for banned topics is mounted at TAMGA_TOPICS_MODEL_DIR,
# and an optional candidate injection model to score in shadow at
# TAMGA_CLASSIFIER_SHADOW_MODEL_DIR; neither is baked in.
ARG TAMGA_CLASSIFIER_MODEL=included

FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS model-included
COPY model/files.txt model/fetch.py /src/
RUN python /src/fetch.py /src/files.txt /model

FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS model-none
RUN mkdir /model

FROM model-${TAMGA_CLASSIFIER_MODEL} AS model

FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS builder

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

LABEL org.opencontainers.image.title="Tamga classifier" \
      org.opencontainers.image.description="Inline prompt-injection classifier service of the Tamga LLM security proxy" \
      org.opencontainers.image.source="https://github.com/yatuk/tamga" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

RUN groupadd -r tamga && useradd -r -g tamga -d /app -s /sbin/nologin tamga && \
    mkdir -p /app && chown tamga:tamga /app

COPY --from=builder /opt/venv /opt/venv
# Read-only for the service user: owned by root.
COPY --from=model /model /opt/tamga/models/prompt-injection-guard-small
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TAMGA_CLASSIFIER_PORT=50052 \
    TAMGA_CLASSIFIER_MODEL_DIR=/models/classifier \
    TAMGA_CLASSIFIER_BUILTIN_MODEL_DIR=/opt/tamga/models/prompt-injection-guard-small

WORKDIR /app
COPY --chown=tamga:tamga . .

USER tamga

EXPOSE 50052

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -m app.healthcheck || exit 1

CMD ["python", "-m", "app.server"]
