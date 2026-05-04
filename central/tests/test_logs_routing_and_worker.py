import sys
from pathlib import Path
import asyncio

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from central.api import logs as logs_api
from central.runtime import CentralRuntime


def test_select_target_queue_mapping():
    class Qs:
        def __init__(self):
            self.ml_queue = object()
            self.rule_queue = object()

    qs = Qs()
    assert logs_api._select_target_queue(qs, "audit") is qs.ml_queue
    assert logs_api._select_target_queue(qs, "windows_event") is qs.rule_queue
    assert logs_api._select_target_queue(qs, "journal") is qs.rule_queue
    assert logs_api._select_target_queue(qs, "auth") is qs.rule_queue


def test_rule_worker_ignores_rule_engine_exceptions():
    runtime = CentralRuntime()

    class BrokenRuleEngine:
        def evaluate(self, *_args, **_kwargs):
            raise RuntimeError("boom")

    runtime.rule_engine = BrokenRuleEngine()

    async def run_once():
        task = asyncio.create_task(runtime._run_rule_worker())
        try:
            # prepare a log document and put it on the rule queue
            doc = {
                "verified_agent_id": "agent-1",
                "verified_campus": "hq",
                "received_at": None,
                "batch_id": "BATCH-1",
                "timestamp": "2026-04-30T12:00:00Z",
                "log_type": "auth",
                "log_data": {"log_type": "auth", "timestamp": "2026-04-30T12:00:00Z", "raw_message": "x"},
            }
            await runtime.queues.rule_queue.put(doc)

            # ensure the db_queue gets a result despite the rule engine throwing
            result = await asyncio.wait_for(runtime.queues.db_queue.get(), timeout=2)
            # result should be a tuple (log_document, detection)
            assert isinstance(result, tuple) and len(result) == 2
            stored_doc, detection = result
            assert stored_doc["batch_id"] == "BATCH-1"
            assert detection is not None
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    import contextlib

    asyncio.run(run_once())
