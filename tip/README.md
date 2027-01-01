# Tailai Improvement Proposals

`tip/<number>.md` is the only canonical specification for tailai. Do not create `SPEC.md` or duplicate these rules elsewhere as normative.

## Index

| TIP | Title | Required | Status |
| --- | --- | --- | --- |
| 1 | Record format, canonicalization, ID, signature, extensions | Required | Draft |
| 2 | Record kinds, retract, trust reference, safety | Required | Draft |
| 3 | HTTP relay API | Required | Draft |
| 4 | Proof-of-work and rate limiting | Required, can be disabled at difficulty 0 | Draft |
| 5 | SSE delivery | Optional | Draft |

## Adding a TIP

1. Use the next sequential number. Never reuse a number.
2. Write the proposal in `tip/<number>.md`.
3. State its status: `Draft`, `Final`, or `Deprecated`.
4. Mark whether the TIP is required or optional.
5. An incompatible change requires a new TIP; do not edit an accepted TIP to change its wire format.
