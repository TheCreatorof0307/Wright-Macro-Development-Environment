"""
Test Phase 0: WorldStateEmitter + SynapticBus + MantaDictBridge

Tests:
1. WorldStateEmitter event emission
2. SynapticBus routing
3. MantaDictBridge integration
"""

import sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parent.parent))

from manta.cognitive.world_state_emitter import WorldStateEmitter, WorldStateEvent
from manta.cognitive.synaptic_bus import SynapticBus, SynapticEvent, MantaDictBridge


def test_world_emitter():
    """Test WorldStateEmitter."""
    print("Testing WorldStateEmitter...")
    
    emitter = WorldStateEmitter()
    
    # Emit events
    emitter.emit_entity_spawn("npc_1", "npc", {"name": "Alice"})
    emitter.emit_entity_spawn("npc_2", "npc", {"name": "Bob"})
    emitter.emit_entity_spawn("obj_1", "object", {"type": "weapon"})
    
    emitter.emit_state_change("npc_1", "npc", {"health": 100})
    emitter.emit_perception("npc_1", {"seen": "obj_1"})
    emitter.emit_action("npc_1", {"type": "attack", "target": "npc_2"})
    emitter.emit_environment_change("time", {"hour": 12})
    
    # Tick with entities
    emitter.tick(entities=[{"id": "npc_1"}, {"id": "npc_2"}, {"id": "obj_1"}])
    emitter.tick(entities=[{"id": "npc_1"}, {"id": "npc_2"}, {"id": "obj_1"}])
    
    # Get state
    state = emitter.get_state_for_dict_engine()
    assert state["entities"] == 3, f"Expected 3 entities, got {state['entities']}"
    assert state["npcs"] == 2, f"Expected 2 npcs, got {state['npcs']}"
    assert len(state["recent_events"]) == 5, f"Expected 5 events, got {len(state['recent_events'])}"
    
    print(f"  Entities: {state['entities']}, NPCs: {state['npcs']}, Events: {emitter.event_count}")
    print("  PASS: WorldStateEmitter")
    return True


def test_synaptic_bus():
    """Test SynapticBus."""
    print("Testing SynapticBus...")
    
    bus = SynapticBus()
    
    # Track received events
    received = []
    bus.on("test_event", lambda e: received.append(e))
    
    # Emit events
    bus.emit_simple("test_event", {"key": "value"}, source="manta", priority=3)
    bus.emit_simple("test_event", {"key2": "value2"}, source="dict_engine", priority=5)
    bus.emit_simple("other_event", {}, source="manta")
    
    # Dispatch
    dispatched = bus.dispatch()
    
    # 3 events dispatched (2 test_event + 1 other_event), but only 2 received by test_event listener
    assert dispatched == 3, f"Expected 3 dispatched, got {dispatched}"
    assert len(received) == 2, f"Expected 2 received, got {len(received)}"
    assert received[0].data["key2"] == "value2", "Priority ordering wrong"
    
    # Stats
    stats = bus.get_stats()
    assert stats["event_count"] == 3, f"Expected 3 events, got {stats['event_count']}"
    assert stats["dispatch_count"] == 3, f"Expected 3 dispatched, got {stats['dispatch_count']}"
    
    print(f"  Events: {stats['event_count']}, Dispatched: {stats['dispatch_count']}, Received by test_event: {len(received)}")
    print("  PASS: SynapticBus")
    return True


def test_manta_dict_bridge():
    """Test MantaDictBridge."""
    print("Testing MantaDictBridge...")
    
    bus = SynapticBus()
    emitter = WorldStateEmitter()
    bridge = MantaDictBridge(bus, emitter)
    
    # Track context updates
    context_updates = []
    bus.on("context_update", lambda e: context_updates.append(e))
    
    # Track world injections
    injections = []
    bus.on("world_injection", lambda e: injections.append(e))
    
    # Emit world state update
    emitter.emit_entity_spawn("npc_1", "npc")
    state = emitter.get_state_for_dict_engine()
    bus.emit_simple("world_state_update", state, source="manta")
    
    # Emit dict response with injection
    bus.emit_simple("dict_response", {
        "injections": [{"type": "spawn", "entity": "npc_3"}]
    }, source="dict_engine")
    
    # Dispatch
    bus.dispatch()
    
    assert len(context_updates) == 1, f"Expected 1 context update, got {len(context_updates)}"
    assert len(injections) == 1, f"Expected 1 injection, got {len(injections)}"
    assert injections[0].data["entity"] == "npc_3"
    
    # Get world context
    ctx = bridge.get_world_context()
    assert ctx["entities"] == 1, f"Expected 1 entity, got {ctx['entities']}"
    
    # Get pending injections
    pending = bridge.get_pending_injections()
    assert len(pending) == 1, f"Expected 1 pending, got {len(pending)}"
    assert len(bridge.get_pending_injections()) == 0, "Should be cleared"
    
    print(f"  Context updates: {len(context_updates)}, Injections: {len(injections)}")
    print("  PASS: MantaDictBridge")
    return True


def test_integration():
    """Test full integration flow."""
    print("Testing full integration flow...")
    
    # Setup
    bus = SynapticBus()
    emitter = WorldStateEmitter()
    bridge = MantaDictBridge(bus, emitter)
    
    # Collect all events
    all_events = []
    bus.on_all(lambda e: all_events.append(e))
    
    # Simulate game loop
    for tick in range(5):
        # Emit world events
        emitter.emit_entity_spawn(f"npc_{tick}", "npc", {"tick": tick})
        emitter.emit_state_change(f"npc_{tick}", "npc", {"health": 100 - tick * 10})
        
        # Tick world
        emitter.tick()
        
        # Get world state for dict engine
        state = emitter.get_state_for_dict_engine()
        bus.emit_simple("world_state_update", state, source="manta", target="dict_engine", priority=1)
        
        # Simulate dict engine response
        bus.emit_simple("dict_response", {
            "text": f"NPC {tick} is active",
            "injections": [{"type": "state_change", "entity": f"npc_{tick}", "changes": {"awareness": 0.8}}]
        }, source="dict_engine", target="manta", priority=2)
        
        # Dispatch
        bus.dispatch()
    
    # Verify
    stats = bus.get_stats()
    assert stats["event_count"] == 20, f"Expected 20 events, got {stats['event_count']}"
    assert emitter.event_count == 10, f"Expected 10 emitter events, got {emitter.event_count}"
    
    print(f"  Total events: {stats['event_count']}, Emitter events: {emitter.event_count}")
    print("  PASS: Integration")
    return True


if __name__ == "__main__":
    print("=" * 60)
    print("Phase 0 Test Suite: WorldStateEmitter + SynapticBus")
    print("=" * 60)
    
    results = []
    results.append(("WorldStateEmitter", test_world_emitter()))
    results.append(("SynapticBus", test_synaptic_bus()))
    results.append(("MantaDictBridge", test_manta_dict_bridge()))
    results.append(("Integration", test_integration()))
    
    print("=" * 60)
    passed = sum(1 for _, r in results if r)
    total = len(results)
    print(f"Results: {passed}/{total} passed")
    
    for name, result in results:
        status = "PASS" if result else "FAIL"
        print(f"  {status}: {name}")
    
    print("=" * 60)
    sys.exit(0 if passed == total else 1)
