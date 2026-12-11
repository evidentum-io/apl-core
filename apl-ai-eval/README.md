# apl-ai-eval

[![crates.io](https://img.shields.io/crates/v/apl-ai-eval.svg)](https://crates.io/crates/apl-ai-eval)
[![docs.rs](https://docs.rs/apl-ai-eval/badge.svg)](https://docs.rs/apl-ai-eval)

AI-Eval vertical profile for APL Protocol (reference implementation of `APL/AI-Eval v1.0`), built on
[`apl-protocol-core`](https://crates.io/crates/apl-protocol-core).

The profile covers frame-bound benchmark observations of a model build (`artifact_digest`, runner, grader,
benchmark variant and split) and profile-specific bridge applicability (`runner-equivalence`,
`grader-equivalence`, `repeatability`). The canonical example "The Two MMLU Scores" — two valid scores under
one label — is refused for comparison by a verifier unless a bridge is present.

## Installation

```sh
cargo add apl-ai-eval
cargo add apl-protocol-core   # the `Profile` trait lives in the core crate
```

Minimum supported Rust version: 1.92.0.

## Usage

```rust
use apl_ai_eval::AiEvalProfile;
use apl_protocol_core::profile::trait_def::Profile;

// Register the profile diagnostic codes once at startup.
apl_ai_eval::register();

// Pass the profile to `verify_receipt` / `evaluate_relation` of `apl-protocol-core`.
let profile = AiEvalProfile;
assert_eq!(profile.id(), "apl/ai-eval/v1.0");
```

## Documentation

The normative text of the protocol is published at <https://apl-protocol.org/protocol> and
<https://apl-protocol.org/data-structures>; the documentation of this crate describes the behavior of this
implementation.

**https://apl-protocol.org/implementations/apl-ai-eval**
**https://apl-protocol.org**

## License

Apache-2.0
