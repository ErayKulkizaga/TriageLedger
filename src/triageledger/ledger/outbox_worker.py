"""Standalone CLI worker relaying PostgreSQL `outbox_events` to Apache Kafka.

Run via:
    python -m triageledger.ledger.outbox_worker --poll-interval-ms 500 --batch-size 50
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import signal
import sys
from collections.abc import Sequence

import structlog
from sqlalchemy.ext.asyncio import create_async_engine

from triageledger.config import get_settings
from triageledger.ledger.kafka_publisher import KafkaOutboxConfig, KafkaOutboxPublisher
from triageledger.ledger.outbox import relay_outbox_batch

logger = structlog.get_logger(__name__)


async def run_relay_loop(
    *,
    bootstrap_servers: str,
    topic_prefix: str,
    batch_size: int = 50,
    poll_interval_ms: int = 500,
    max_attempts: int = 5,
    once: bool = False,
) -> dict[str, int]:
    """Continuously drain `outbox_events` via `FOR UPDATE SKIP LOCKED` into Kafka."""
    settings = get_settings()
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    stop_event = asyncio.Event()

    def _handle_signal() -> None:
        logger.info("outbox_worker_shutdown_requested")
        stop_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, _handle_signal)

    config = KafkaOutboxConfig(
        bootstrap_servers=bootstrap_servers,
        topic_prefix=topic_prefix,
        client_id=settings.kafka_client_id,
    )
    totals = {"claimed": 0, "dispatched": 0, "retried": 0, "failed": 0}

    try:
        async with KafkaOutboxPublisher(config) as publisher:
            logger.info(
                "outbox_worker_started",
                bootstrap_servers=bootstrap_servers,
                topic_prefix=topic_prefix,
                batch_size=batch_size,
            )
            while not stop_event.is_set():
                stats = await relay_outbox_batch(
                    engine,
                    dispatcher=publisher,
                    batch_size=batch_size,
                    max_attempts=max_attempts,
                )
                for key in totals:
                    totals[key] += stats[key]

                if stats["claimed"] > 0:
                    logger.info("outbox_batch_relayed", **stats)

                if once:
                    break

                if stats["claimed"] < batch_size:
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            stop_event.wait(),
                            timeout=max(poll_interval_ms, 50) / 1000.0,
                        )
    finally:
        await engine.dispose()

    logger.info("outbox_worker_stopped", **totals)
    return totals


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    settings = get_settings()
    parser = argparse.ArgumentParser(
        description="Relay PostgreSQL SKIP LOCKED outbox_events to Apache Kafka."
    )
    parser.add_argument(
        "--bootstrap-servers",
        default=settings.kafka_bootstrap_servers or "localhost:9092",
        help="Kafka bootstrap servers (default: KAFKA_BOOTSTRAP_SERVERS or localhost:9092)",
    )
    parser.add_argument(
        "--topic-prefix",
        default=settings.kafka_topic_prefix,
        help="Kafka topic prefix (default: triageledger.events)",
    )
    parser.add_argument("--batch-size", type=int, default=50)
    parser.add_argument("--poll-interval-ms", type=int, default=500)
    parser.add_argument("--max-attempts", type=int, default=5)
    parser.add_argument(
        "--once",
        action="store_true",
        help="Relay a single batch and exit (useful for CronJobs or smoke tests).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    asyncio.run(
        run_relay_loop(
            bootstrap_servers=args.bootstrap_servers,
            topic_prefix=args.topic_prefix,
            batch_size=args.batch_size,
            poll_interval_ms=args.poll_interval_ms,
            max_attempts=args.max_attempts,
            once=args.once,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
