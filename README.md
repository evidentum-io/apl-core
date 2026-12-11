# apl-protocol-core

[![crates.io](https://img.shields.io/crates/v/apl-protocol-core.svg)](https://crates.io/crates/apl-protocol-core)
[![docs.rs](https://docs.rs/apl-protocol-core/badge.svg)](https://docs.rs/apl-protocol-core)

Pure verification library for APL Protocol v1.0 (Anchored Parallax Log) — reference APL-on-ATL profile.

`apl-protocol-core` is the APL core: claims, frames, pairwise relations, bridges, transformations and
diagnostics. It performs no I/O and no carrier cryptography; a carrier verifier and artifact resolvers are
supplied by the caller. The GitHub repository is `evidentum-io/apl-core`.

## Installation

```sh
cargo add apl-protocol-core
cargo add serde_json   # used by the example below
```

Minimum supported Rust version: 1.92.0.

## Usage

Frames are content-addressed: the identity of a frame is the SHA-256 of its canonical JSON form.

```rust
use apl_protocol_core::prelude::*;

let frame = serde_json::json!({
    "version": "1.0",
    "observer": "evaluator",
    "procedure": "exact-match",
    "aspect": ["accuracy"],
    "scope": "benchmark/dev",
    "invariance": ["same-prompts"],
    "exclusions": ["no-contamination-check"]
});

// Structural and kernel validation of the frame.
let parsed = Frame::parse(&frame).expect("valid frame");

// Resolve it by its content hash.
let mut frames = InMemoryFrameResolver::new();
let hash = frames.insert(frame);
assert_eq!(hash, parsed.canonical_hash());
assert!(matches!(frames.resolve(&hash), FrameResolution::Found(_)));
```

Single-receipt verification is `verify_receipt` and pairwise relation evaluation is `evaluate_relation`;
both take a caller-supplied `CarrierVerifier` and resolvers. See the crate documentation on
[docs.rs](https://docs.rs/apl-protocol-core).

## Related crates

- `apl-ai-eval` — reference implementation of the `APL/AI-Eval` vertical profile: frame-bound
  benchmark observations of a model build (`artifact_digest`, runner, grader, benchmark variant
  and split), profile-specific bridge applicability (`runner-equivalence`, `grader-equivalence`,
  `repeatability`) and the canonical example "The Two MMLU Scores" — two valid scores under one label
  that a verifier refuses to compare without a bridge.

## Documentation

The normative text of the protocol is published at <https://apl-protocol.org/protocol> and
<https://apl-protocol.org/data-structures>; the documentation of this crate describes the behavior of this
implementation.

Full documentation is available at:

**https://apl-protocol.org/implementations/apl-core**
**https://apl-protocol.org**

## License

Apache-2.0
