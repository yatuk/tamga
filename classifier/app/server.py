"""gRPC server of the classifier service."""

from __future__ import annotations

import asyncio
import os
import signal
import time

import grpc
import structlog

from classifier.v1.classifier_pb2 import (  # type: ignore[import-untyped]
    ClassifyRequest,
    ClassifyResponse,
    HealthRequest,
    HealthResponse,
    TopicScores,
    TopicsRequest,
    TopicsResponse,
)
from classifier.v1.classifier_pb2_grpc import (  # type: ignore[import-untyped]
    ClassifierServiceServicer,
    add_ClassifierServiceServicer_to_server,
)

from app import service_auth
from app.classifier import BUILTIN_ENV, Classifier, ClassifierUnavailable
from app.shadow import Shadow
from app.topics import TopicModel, TopicsUnavailable

logger = structlog.get_logger()

# A request is one model run per window. Bounding what one call may ask for
# keeps a single caller from holding the CPU.
MAX_TEXTS = 64
MAX_CHARS = 200_000

# A topic call is one model run per window of each text, with every topic
# in it, and a run grows with the number of topics. These bound it well
# above what the policy lets the proxy send (topics.banned, max_chars).
MAX_TOPIC_TEXTS = 32
MAX_TOPICS = 32
MAX_TOPIC_CHARS = 500
MAX_TOPIC_TEXT_CHARS = 50_000


class ClassifierServicer(ClassifierServiceServicer):
    def __init__(self, classifier: Classifier, topics: TopicModel | None = None, shadow: Shadow | None = None) -> None:
        self._classifier = classifier
        self._topics = topics if topics is not None else TopicModel(model_dir="")
        self._shadow = shadow if shadow is not None else Shadow(Classifier(model_dir="", dir_env="TAMGA_CLASSIFIER_SHADOW_MODEL_DIR"))

    async def Classify(  # type: ignore[override]
        self,
        request: ClassifyRequest,
        context: grpc.aio.ServicerContext,
    ) -> ClassifyResponse:
        start = time.monotonic()
        clf = self._classifier
        if not clf.available:
            await context.abort(grpc.StatusCode.UNAVAILABLE, clf.reason)
        texts = list(request.texts)
        if len(texts) > MAX_TEXTS or sum(len(t) for t in texts) > MAX_CHARS:
            await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too much text in one call")
        # The shadow model, when one is loaded, starts first and runs beside
        # the primary on a thread of its own (app.shadow). Its scores are
        # only returned, never acted on here.
        shadow_job = self._shadow.start(texts)
        try:
            # Inference is CPU-bound; off the event loop, so health checks
            # are still answered while it runs.
            scores = await asyncio.to_thread(clf.score, texts)
        except ClassifierUnavailable as exc:
            await context.abort(grpc.StatusCode.UNAVAILABLE, str(exc))
        except Exception as exc:
            logger.warning("classifier_failed", request_id=request.request_id, error=str(exc))
            await context.abort(grpc.StatusCode.INTERNAL, "classifier failed")
        primary_ms = round((time.monotonic() - start) * 1000, 2)
        shadow = await self._shadow.collect(shadow_job)
        return ClassifyResponse(
            scores=[s.score for s in scores],
            truncated=[s.truncated for s in scores],
            model=clf.model_name,
            # The primary's own time: what a shadow wait adds is in the
            # call's time as the caller sees it, not here.
            duration_ms=primary_ms,
            shadow_scores=[s.score for s in shadow.scores],
            shadow_truncated=[s.truncated for s in shadow.scores],
            shadow_model=self._shadow.model_name if self._shadow.available else "",
            shadow_duration_ms=shadow.duration_ms,
            shadow_skipped=shadow.skipped,
        )

    async def ClassifyTopics(  # type: ignore[override]
        self,
        request: TopicsRequest,
        context: grpc.aio.ServicerContext,
    ) -> TopicsResponse:
        start = time.monotonic()
        model = self._topics
        if not model.available:
            await context.abort(grpc.StatusCode.UNAVAILABLE, model.reason)
        texts = list(request.texts)
        topics = list(request.topics)
        if not topics or any(not t.strip() for t in topics):
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "every topic needs a description")
        if (
            len(texts) > MAX_TOPIC_TEXTS
            or len(topics) > MAX_TOPICS
            or any(len(t) > MAX_TOPIC_CHARS for t in topics)
            or sum(len(t) for t in texts) > MAX_TOPIC_TEXT_CHARS
        ):
            await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too much text or too many topics in one call")
        try:
            results = await asyncio.to_thread(model.score, texts, topics)
        except TopicsUnavailable as exc:
            await context.abort(grpc.StatusCode.UNAVAILABLE, str(exc))
        except Exception as exc:
            # The text is not logged, and neither are the topics.
            logger.warning("topics_failed", request_id=request.request_id, error_type=type(exc).__name__)
            await context.abort(grpc.StatusCode.INTERNAL, "topic classification failed")
        return TopicsResponse(
            results=[TopicScores(scores=r.scores, truncated=r.truncated) for r in results],
            model=model.model_name,
            duration_ms=round((time.monotonic() - start) * 1000, 2),
        )

    async def Health(  # type: ignore[override]
        self,
        request: HealthRequest,
        context: grpc.aio.ServicerContext,
    ) -> HealthResponse:
        clf, topics, shadow = self._classifier, self._topics, self._shadow
        return HealthResponse(
            available=clf.available,
            model=clf.model_name,
            reason=clf.reason,
            topics_available=topics.available,
            topics_model=topics.model_name,
            topics_reason=topics.reason,
            shadow_available=shadow.available,
            shadow_model=shadow.model_name,
            shadow_reason=shadow.reason,
        )


async def serve(
    classifier: Classifier,
    port: int,
    topics: TopicModel | None = None,
    shadow: Shadow | None = None,
    token: str = "",
    credentials: grpc.ServerCredentials | None = None,
) -> grpc.aio.Server:
    """Start the server. With *token*, a call without it is refused; with
    *credentials*, the port speaks TLS."""
    server = grpc.aio.server(
        interceptors=[service_auth.TokenInterceptor(token)],
        options=[
            ("grpc.keepalive_time_ms", 30000),
            ("grpc.keepalive_timeout_ms", 5000),
            ("grpc.keepalive_permit_without_calls", True),
            ("grpc.http2.max_pings_without_data", 0),
        ],
    )
    servicer = ClassifierServicer(classifier, topics, shadow)
    add_ClassifierServiceServicer_to_server(servicer, server)
    if credentials is not None:
        server.add_secure_port(f"[::]:{port}", credentials)
    else:
        server.add_insecure_port(f"[::]:{port}")
    await server.start()
    logger.info(
        "classifier_listening",
        port=port,
        token=bool(token),
        tls=credentials is not None,
        available=classifier.available,
        model=classifier.model_name,
        topics_available=servicer._topics.available,
        topics_model=servicer._topics.model_name,
        shadow_available=servicer._shadow.available,
        shadow_model=servicer._shadow.model_name,
    )
    return server


async def main() -> None:
    port = int(os.environ.get("TAMGA_CLASSIFIER_PORT", "50052"))
    # Read before any model is loaded: a missing token or a broken TLS
    # setting stops the start at once.
    token = service_auth.load_token("TAMGA_CLASSIFIER_TOKEN")
    credentials = service_auth.server_credentials()
    server = await serve(Classifier(builtin_env=BUILTIN_ENV), port, TopicModel(), Shadow(), token=token, credentials=credentials)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            pass
    await stop.wait()
    await server.stop(5.0)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except service_auth.ServiceAuthError as exc:
        logger.error("classifier_refusing_to_start", reason=str(exc))
        raise SystemExit(2) from None
