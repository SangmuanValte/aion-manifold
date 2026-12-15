from __future__ import annotations

from collections import defaultdict
from typing import Any

from .store import EventStore

SIGNAL_KINDS = {
    "stated_need", "objection", "constraint", "outcome",
    "correction", "unresolved_question", "other",
}
SOURCE_KINDS = {"participant_statement", "operator_observation", "external_document"}
VERIFICATION_STATES = {"unverified", "documented", "independently_verified"}
REVIEW_DECISIONS = {"approve_for_implementation_review", "reject"}


class ConversationEngine:
    """Records minimized conversation signals and proposes—not applies—adaptations."""

    def __init__(self, store: EventStore):
        self.store = store

    def record_signal(
        self, *, conversation_ref: str, signal_kind: str, summary: str,
        source_kind: str, source_ref: str, recorded_by: str,
        consent_confirmed: bool, data_minimized: bool,
        verification: str = "unverified",
    ) -> str:
        if signal_kind not in SIGNAL_KINDS:
            raise ValueError(f"signal_kind must be one of: {', '.join(sorted(SIGNAL_KINDS))}")
        if source_kind not in SOURCE_KINDS:
            raise ValueError(f"source_kind must be one of: {', '.join(sorted(SOURCE_KINDS))}")
        if verification not in VERIFICATION_STATES:
            raise ValueError(f"verification must be one of: {', '.join(sorted(VERIFICATION_STATES))}")
        if not consent_confirmed:
            raise ValueError("Signal capture requires the operator to confirm an appropriate consent basis.")
        if not data_minimized:
            raise ValueError("Signal capture requires confirmation that personal data was minimized.")
        required = (conversation_ref, summary, source_ref, recorded_by)
        if any(not str(value).strip() for value in required):
            raise ValueError("conversation_ref, summary, source_ref, and recorded_by are required.")
        if len(summary) > 500:
            raise ValueError("summary must be 500 characters or fewer; do not paste full transcripts.")
        if len(conversation_ref) > 100 or len(source_ref) > 300:
            raise ValueError("Reference fields exceed their maximum length.")

        event = self.store.append("CONVERSATION_SIGNAL_RECORDED", {
            "conversation_ref": conversation_ref,
            "signal_kind": signal_kind,
            "summary": summary,
            "source_kind": source_kind,
            "source_ref": source_ref,
            "recorded_by": recorded_by,
            "consent_confirmed": True,
            "data_minimized": True,
            "verification": verification,
            "interpretation_note": "Operator-coded signal; not ground truth and not a psychological profile.",
        })
        return event["event_id"]

    def signals(self) -> list[dict[str, Any]]:
        return [
            e["payload"] | {"event_id": e["event_id"]}
            for e in self.store.read("CONVERSATION_SIGNAL_RECORDED")
        ]

    def pattern_summary(self) -> dict[str, Any]:
        signals = self.signals()
        grouped: dict[str, set[str]] = defaultdict(set)
        for signal in signals:
            grouped[signal["signal_kind"]].add(signal["conversation_ref"])
        patterns = [
            {
                "signal_kind": kind,
                "signal_count": sum(1 for s in signals if s["signal_kind"] == kind),
                "distinct_conversations": len(refs),
            }
            for kind, refs in grouped.items()
        ]
        patterns.sort(key=lambda item: (-item["distinct_conversations"], item["signal_kind"]))
        return {
            "patterns": patterns,
            "total_signals": len(signals),
            "distinct_conversations": len({s["conversation_ref"] for s in signals}),
            "interpretation": "Frequency summary only; it does not establish causality, truth, intent, or strategy effectiveness.",
        }

    def create_adaptation_proposal(
        self, *, signal_kind: str, change_summary: str, rationale: str,
        proposed_by: str, minimum_distinct_conversations: int = 3,
    ) -> str:
        if signal_kind not in SIGNAL_KINDS:
            raise ValueError("Unknown signal kind.")
        if minimum_distinct_conversations < 3:
            raise ValueError("The minimum distinct-conversation threshold cannot be below 3.")
        summary = self.pattern_summary()
        match = next((p for p in summary["patterns"] if p["signal_kind"] == signal_kind), None)
        if not match or match["distinct_conversations"] < minimum_distinct_conversations:
            actual = match["distinct_conversations"] if match else 0
            raise ValueError(
                f"Insufficient observations: {actual} distinct conversations; "
                f"{minimum_distinct_conversations} required."
            )
        if not all(x.strip() for x in (change_summary, rationale, proposed_by)):
            raise ValueError("change_summary, rationale, and proposed_by are required.")
        event = self.store.append("ADAPTATION_PROPOSED", {
            "signal_kind": signal_kind,
            "observed_distinct_conversations": match["distinct_conversations"],
            "observed_signal_count": match["signal_count"],
            "minimum_distinct_conversations": minimum_distinct_conversations,
            "change_summary": change_summary,
            "rationale": rationale,
            "proposed_by": proposed_by,
            "status": "PENDING_HUMAN_REVIEW",
            "runtime_effect": "NONE",
            "warning": "Aggregate frequency does not establish causality or prove the proposed change will work.",
        })
        return event["event_id"]

    def review_proposal(
        self, *, proposal_event_id: str, reviewer: str, decision: str, rationale: str
    ) -> str:
        if decision not in REVIEW_DECISIONS:
            raise ValueError(f"decision must be one of: {', '.join(sorted(REVIEW_DECISIONS))}")
        if not reviewer.strip() or not rationale.strip():
            raise ValueError("reviewer and rationale are required.")
        proposals = {
            e["event_id"]: e["payload"] for e in self.store.read("ADAPTATION_PROPOSED")
        }
        if proposal_event_id not in proposals:
            raise ValueError("Unknown adaptation proposal.")
        proposal = proposals[proposal_event_id]
        if reviewer == proposal["proposed_by"]:
            raise ValueError("Separation of duties: the proposer cannot review their own proposal.")
        prior = [
            e for e in self.store.read("ADAPTATION_REVIEWED")
            if e["payload"]["proposal_event_id"] == proposal_event_id
        ]
        if prior:
            raise ValueError("This proposal already has a review record; create a new proposal to reconsider.")
        event = self.store.append("ADAPTATION_REVIEWED", {
            "proposal_event_id": proposal_event_id,
            "reviewer": reviewer,
            "decision": decision,
            "rationale": rationale,
            "status": (
                "APPROVED_FOR_SEPARATE_IMPLEMENTATION_REVIEW"
                if decision == "approve_for_implementation_review" else "REJECTED"
            ),
            "runtime_effect": "NONE",
            "authorization": "NOT_GRANTED",
        })
        return event["event_id"]

    def kcis_inputs(self) -> dict[str, Any]:
        return {
            "candidate_signals": self.pattern_summary()["patterns"],
            "intent_created": False,
            "authorization": "NOT_GRANTED",
            "execution": "NOT_PERFORMED",
            "next_step": "A named human reviews candidate signals and defines any proposed intent.",
        }
