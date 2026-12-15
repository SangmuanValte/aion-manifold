from __future__ import annotations

import argparse
import json
import sys

from .engine import ConversationEngine
from .store import EventStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ks-conversation",
        description="KAIROSEED governed conversation signal ledger (research / HOLD)",
    )
    parser.add_argument("--db", default="./kairoseed-conversations.sqlite3")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Initialize the SQLite event store")

    add = commands.add_parser("signal-add", help="Record one minimized conversation signal")
    add.add_argument("--conversation-ref", required=True)
    add.add_argument("--kind", required=True)
    add.add_argument("--summary", required=True)
    add.add_argument("--source-kind", required=True)
    add.add_argument("--source-ref", required=True)
    add.add_argument("--recorded-by", required=True)
    add.add_argument("--verification", default="unverified")
    add.add_argument("--consent-confirmed", action="store_true")
    add.add_argument("--data-minimized", action="store_true")

    commands.add_parser("signals-summary", help="Aggregate signal counts by category")
    commands.add_parser("kcis-inputs", help="Show bounded candidate signals for human KCIS review")
    commands.add_parser("events", help="Print append-only event history")
    commands.add_parser("verify-chain", help="Verify local event-chain consistency")

    proposal = commands.add_parser("proposal-create", help="Create a human-authored adaptation proposal")
    proposal.add_argument("--signal-kind", required=True)
    proposal.add_argument("--change-summary", required=True)
    proposal.add_argument("--rationale", required=True)
    proposal.add_argument("--proposed-by", required=True)
    proposal.add_argument("--minimum-conversations", type=int, default=3)

    review = commands.add_parser("proposal-review", help="Review a proposal; never applies it to runtime")
    review.add_argument("--proposal-event-id", required=True)
    review.add_argument("--reviewer", required=True)
    review.add_argument("--decision", choices=[
        "approve_for_implementation_review", "reject"
    ], required=True)
    review.add_argument("--rationale", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = EventStore(args.db)
    engine = ConversationEngine(store)
    try:
        if args.command == "init":
            print(f"Initialized: {args.db}")
        elif args.command == "signal-add":
            print(engine.record_signal(
                conversation_ref=args.conversation_ref,
                signal_kind=args.kind,
                summary=args.summary,
                source_kind=args.source_kind,
                source_ref=args.source_ref,
                recorded_by=args.recorded_by,
                consent_confirmed=args.consent_confirmed,
                data_minimized=args.data_minimized,
                verification=args.verification,
            ))
        elif args.command == "signals-summary":
            print(json.dumps(engine.pattern_summary(), indent=2, ensure_ascii=False))
        elif args.command == "kcis-inputs":
            print(json.dumps(engine.kcis_inputs(), indent=2, ensure_ascii=False))
        elif args.command == "proposal-create":
            print(engine.create_adaptation_proposal(
                signal_kind=args.signal_kind,
                change_summary=args.change_summary,
                rationale=args.rationale,
                proposed_by=args.proposed_by,
                minimum_distinct_conversations=args.minimum_conversations,
            ))
        elif args.command == "proposal-review":
            print(engine.review_proposal(
                proposal_event_id=args.proposal_event_id,
                reviewer=args.reviewer,
                decision=args.decision,
                rationale=args.rationale,
            ))
        elif args.command == "events":
            print(json.dumps(store.read(), indent=2, ensure_ascii=False))
        elif args.command == "verify-chain":
            valid, message = store.verify()
            print(("PASS: " if valid else "FAIL: ") + message)
            return 0 if valid else 2
        return 0
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
