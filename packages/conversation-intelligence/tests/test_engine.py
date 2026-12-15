from kairoseed_conversation.engine import ConversationEngine
from kairoseed_conversation.store import EventStore


def make_engine(tmp_path):
    return ConversationEngine(EventStore(tmp_path / "signals.db"))


def add_signal(engine, ref, kind="objection"):
    return engine.record_signal(
        conversation_ref=ref,
        signal_kind=kind,
        summary="Participant stated that the current offer is not relevant.",
        source_kind="participant_statement",
        source_ref=f"redacted-note-{ref}",
        recorded_by="operator-a",
        consent_confirmed=True,
        data_minimized=True,
        verification="unverified",
    )


def test_records_and_summarizes_distinct_conversations(tmp_path):
    engine = make_engine(tmp_path)
    add_signal(engine, "conv-1")
    add_signal(engine, "conv-1")
    add_signal(engine, "conv-2")
    summary = engine.pattern_summary()
    assert summary["total_signals"] == 3
    assert summary["distinct_conversations"] == 2
    assert summary["patterns"][0]["distinct_conversations"] == 2


def test_requires_consent_and_data_minimization(tmp_path):
    engine = make_engine(tmp_path)
    try:
        engine.record_signal(
            conversation_ref="conv-1", signal_kind="objection", summary="No.",
            source_kind="participant_statement", source_ref="note-1",
            recorded_by="operator", consent_confirmed=False, data_minimized=True,
        )
    except ValueError as exc:
        assert "consent" in str(exc)
    else:
        raise AssertionError("Expected consent guard to reject the signal")


def test_proposal_threshold_and_independent_review(tmp_path):
    engine = make_engine(tmp_path)
    add_signal(engine, "conv-1")
    add_signal(engine, "conv-2")
    try:
        engine.create_adaptation_proposal(
            signal_kind="objection", change_summary="Change message",
            rationale="Test idea", proposed_by="operator-a",
        )
    except ValueError as exc:
        assert "Insufficient observations" in str(exc)
    else:
        raise AssertionError("Expected threshold guard")

    add_signal(engine, "conv-3")
    proposal_id = engine.create_adaptation_proposal(
        signal_kind="objection", change_summary="Review a clearer explanation",
        rationale="Three distinct conversations contain this coded signal.",
        proposed_by="operator-a",
    )
    try:
        engine.review_proposal(
            proposal_event_id=proposal_id, reviewer="operator-a",
            decision="approve_for_implementation_review", rationale="Self review",
        )
    except ValueError as exc:
        assert "Separation of duties" in str(exc)
    else:
        raise AssertionError("Expected self-review guard")

    engine.review_proposal(
        proposal_event_id=proposal_id, reviewer="reviewer-b",
        decision="approve_for_implementation_review",
        rationale="Reviewed for a separate implementation assessment.",
    )
    inputs = engine.kcis_inputs()
    assert inputs["intent_created"] is False
    assert inputs["execution"] == "NOT_PERFORMED"


def test_hash_chain_and_append_only(tmp_path):
    store = EventStore(tmp_path / "chain.db")
    store.append("TEST_EVENT", {"value": 1})
    assert store.verify()[0] is True
    with store.connect() as con:
        try:
            con.execute("UPDATE events SET event_type='CHANGED' WHERE seq=1")
        except Exception as exc:
            assert "append-only" in str(exc)
        else:
            raise AssertionError("Expected append-only trigger to reject update")
    assert store.verify()[0] is True
