# Conversation Intelligence — Governed Signal Layer

Status: PROPOSED / research implementation / HOLD  
Production: NO

## Purpose

Conversation records become a first-class, persistent input to KAIROSEED research.
They do not become an authority source and do not bypass governance.

## Corrected loop

    Conversation
        |
        v
    Signal Capture (consent + minimization)
        |
        v
    Append-only Event Log
        |
        v
    Pattern Summary (descriptive counts only)
        |
        v
    Adaptation Proposal (human-authored)
        |
        v
    Independent Human Review
        |
        v
    KCIS Candidate Input
        |
        v
    SIC Validation
        |
        v
    Named Human Authorization
        |
        v
    CBL Compilation
        |
        v
    KEE Execution (only when separately implemented and authorized)
        |
        v
    Observation + Verification + Evidence

The package at packages/conversation-intelligence implements signal capture, local
event persistence, descriptive pattern summaries, and proposal/review records. It
does not implement KCIS, SIC, CBL, or KEE. Their interfaces must be discovered from
and integrated with their actual source contracts rather than inferred from sample
pseudocode.

## Signal record semantics

Each signal includes a pseudonymous conversation reference, neutral signal category,
short redacted summary, source kind and reference, operator identity, operator-
confirmed consent and data-minimization flags, and a verification status.

No full transcript is stored. The verification value is a recorded assertion, not a
system-verified property. A participant statement establishes that a statement was
recorded; it does not establish the truth of its content.

## Adaptation semantics

Pattern aggregation counts signal categories across distinct conversation references.
It does not infer causality, psychological traits, intent, or strategy effectiveness.

An operator may author a proposed change when at least three distinct conversation
references support the descriptive pattern. A different reviewer must review it.
Approval means only that the proposal may proceed to a separate implementation
assessment. It has no runtime effect.

## Invariants

- Conversation is not ground truth.
- Frequency is not causality.
- Interpretation is not fact.
- Proposal is not authorization.
- Authorization is not execution.
- CI success is not human authorization.
- Unknown or missing authorization means HOLD.
- No automatic strategy mutation or intent generation.
- No automatic KEE invocation from conversation signals.
- No profiling or manipulative targeting based on inferred psychology.

## Repository integration gap

At the inspected baseline, the repository contains a React/Vite shell and governance
documentation, but no implemented Python KCIS/SIC/CBL/KEE runtime contracts. The
conversation package is an additive sidecar until those contracts are supplied and
reviewed.

The existing CI workflow's authorization language must be reconciled separately:
code-quality checks can report validation status, but cannot grant operational
authorization. A named human decision must remain distinct.
