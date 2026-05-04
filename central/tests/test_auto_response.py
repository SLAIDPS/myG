import pytest
import asyncio
from datetime import datetime, UTC, timedelta
from central.runtime import CentralRuntime

def test_auto_respond_disabled():
    async def run_test():
        runtime = CentralRuntime()
        await runtime.store.set_config({"auto_response_enabled": False})
        
        pusher_called = False
        def mock_push(*args, **kwargs):
            nonlocal pusher_called
            pusher_called = True
            return {"status": "executed"}
            
        runtime.action_pusher.push = mock_push
        
        alert = {"severity": "critical", "recommended_action": "block_ip", "alert_id": "ALT-1"}
        log_doc = {"verified_agent_id": "agent1", "log_data": {"ip": "10.0.0.1"}}
        await runtime.store.upsert_agent("agent1", {"agent_id": "agent1", "host": "127.0.0.1"})
        
        await runtime._maybe_auto_respond(alert, log_doc)
        assert not pusher_called
    asyncio.run(run_test())

def test_auto_respond_enabled():
    async def run_test():
        runtime = CentralRuntime()
        await runtime.store.set_config({"auto_response_enabled": True, "auto_response_min_severity": "high"})
        
        pusher_called = False
        def mock_push(*args, **kwargs):
            nonlocal pusher_called
            pusher_called = True
            return {"status": "executed"}
            
        runtime.action_pusher.push = mock_push
        
        alert = {"severity": "critical", "recommended_action": "block_ip", "alert_id": "ALT-1"}
        log_doc = {"verified_agent_id": "agent1", "log_data": {"ip": "10.0.0.1"}}
        await runtime.store.upsert_agent("agent1", {"agent_id": "agent1", "host": "127.0.0.1"})
        
        await runtime._maybe_auto_respond(alert, log_doc)
        assert pusher_called
    asyncio.run(run_test())

def test_auto_respond_cooldown():
    async def run_test():
        runtime = CentralRuntime()
        await runtime.store.set_config({"auto_response_enabled": True, "auto_response_min_severity": "high", "auto_response_cooldown_seconds": 300})
        
        push_count = 0
        def mock_push(*args, **kwargs):
            nonlocal push_count
            push_count += 1
            return {"status": "executed"}
            
        runtime.action_pusher.push = mock_push
        
        alert = {"severity": "critical", "recommended_action": "block_ip", "alert_id": "ALT-1"}
        log_doc = {"verified_agent_id": "agent1", "log_data": {"ip": "10.0.0.1"}}
        await runtime.store.upsert_agent("agent1", {"agent_id": "agent1", "host": "127.0.0.1"})
        
        await runtime._maybe_auto_respond(alert, log_doc)
        assert push_count == 1
        
        await runtime._maybe_auto_respond(alert, log_doc)
        assert push_count == 1
        
        runtime.last_action["10.0.0.1"]["block_ip"] = datetime.now(UTC) - timedelta(seconds=301)
        await runtime._maybe_auto_respond(alert, log_doc)
        assert push_count == 2
    asyncio.run(run_test())

def test_auto_respond_rate_limit():
    async def run_test():
        runtime = CentralRuntime()
        await runtime.store.set_config({
            "auto_response_enabled": True, 
            "auto_response_min_severity": "high", 
            "auto_response_cooldown_seconds": 0,
            "auto_response_max_actions_per_window": 2
        })
        
        push_count = 0
        def mock_push(*args, **kwargs):
            nonlocal push_count
            push_count += 1
            return {"status": "executed"}
            
        runtime.action_pusher.push = mock_push
        
        alert = {"severity": "critical", "recommended_action": "block_ip", "alert_id": "ALT-1"}
        log_doc = {"verified_agent_id": "agent1", "log_data": {"ip": "10.0.0.1"}}
        await runtime.store.upsert_agent("agent1", {"agent_id": "agent1", "host": "127.0.0.1"})
        
        await runtime._maybe_auto_respond(alert, log_doc)
        await runtime._maybe_auto_respond(alert, log_doc)
        await runtime._maybe_auto_respond(alert, log_doc)
        
        assert push_count == 2
    asyncio.run(run_test())
