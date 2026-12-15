# KAIROSEED Conversation Intelligence

Version 0.1.0 | Status: Research prototype / HOLD | Production authorization: NO

This additive Python sidecar makes conversation-derived signals persistent and
reviewable. It does not claim that KCIS, SIC, CBL, or KEE are implemented runtime
modules in this repository.

## Governing boundary

A conversation is a source-bearing record, not ground truth. A coded signal is an
operator interpretation, not an authenticated fact. Frequency is not causality.
A reviewed adaptation proposal has no runtime effect.

The package implements minimized signal capture, SQLite append-only persistence,
local SHA-256 chain verification, descriptive category counts, human-authored
adaptation proposals, and separate human review.

It does not store full transcripts, infer personality or psychological traits,
predict conversion, generate pressure tactics, change strategy rules, create intents
automatically, authorize, compile, or execute actions.

## Install

From this directory, run:

    python -m pip install -e ".[test]"

## CLI

Initialize:

    ks-conversation --db ./conversation-signals.sqlite3 init

Record a minimized signal:

    ks-conversation --db ./conversation-signals.sqlite3 signal-add \
      --conversation-ref conv-001 \
      --kind objection \
      --summary "Participant said the current offer is not relevant." \
      --source-kind participant_statement \
      --source-ref redacted-note-001 \
      --recorded-by operator-1 \
      --verification unverified \
      --consent-confirmed \
      --data-minimized

Inspect:

    ks-conversation --db ./conversation-signals.sqlite3 signals-summary
    ks-conversation --db ./conversation-signals.sqlite3 kcis-inputs
    ks-conversation --db ./conversation-signals.sqlite3 verify-chain

Signal kinds: stated_need, objection, constraint, outcome, correction,
unresolved_question, other.

Create a proposal only after the signal category appears in at least three distinct
conversation references:

    ks-conversation --db ./conversation-signals.sqlite3 proposal-create \
      --signal-kind objection \
      --change-summary "Review whether the offer explanation needs clarification" \
      --rationale "Three distinct conversation records contain this coded signal." \
      --proposed-by operator-1

A different reviewer must review it using proposal-review. The proposer and reviewer
fields are operator-supplied identifiers, not authenticated identities; the package
does not implement user authentication or cryptographic separation of duties.
Approval means only approved for separate implementation review. It does not alter
strategy rules or authorize runtime behavior.

## Data handling

Use pseudonymous conversation references and short redacted summaries, not full
transcripts. Do not record passwords, contact details, sensitive personal data, or
speculative psychological labels. Consent and minimization flags are operator
attestations; the software does not authenticate them.

The local hash chain is not an external timestamp, trusted signature, independent
custody proof, or protection against replacement of the database file.

Claim <= Evidence <= Established Scope.
