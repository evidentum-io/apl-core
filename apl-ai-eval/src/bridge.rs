//! AI-Eval bridge applicability algorithm per the APL/AI-Eval profile.
//! Profile-specific diagnostics.

use serde_json::Value;

use apl_protocol_core::core::bridge::Bridge;
use apl_protocol_core::core::frame::{Frame, StringOrObject};
use apl_protocol_core::core::jcs::{canonical_equal, canonical_equal_after_strip};
use apl_protocol_core::core::relation::RelationQuery;
use apl_protocol_core::profile::trait_def::BridgeCheckResult;

use crate::diagnostics::{
    APL_AI_EVAL_BRIDGE_ASPECT_FAMILY_MISMATCH, APL_AI_EVAL_BRIDGE_GRADER_MISMATCH,
    APL_AI_EVAL_BRIDGE_KIND_INVALID, APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH,
    APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID, APL_AI_EVAL_BRIDGE_RUNNER_MISMATCH,
    APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH, APL_AI_EVAL_BRIDGE_SOURCE_ASPECT_MISMATCH,
    APL_AI_EVAL_BRIDGE_TARGET_ASPECT_MISMATCH,
};
use crate::frame::check_frame as check_ai_eval_frame_conformance;

// APL Core pairwise diagnostic used in the defensive frame-match step.
use apl_protocol_core::diagnostics::APL_BRIDGE_FRAME_MISMATCH;

/// Check whether `bridge` is applicable under the AI-Eval profile constraints
/// (the APL/AI-Eval profile).
///
/// Returns `Ok(())` iff every applicability check passes. Returns `Err(diags)` otherwise,
/// with `diags` taken from the profile diagnostic set.
///
/// # Errors
///
/// Returns `Err(Vec<DiagnosticCode>)` if the bridge violates any AI-Eval
/// profile-specific applicability constraint. The diagnostics are appended to
/// `PairwiseOutput.diagnostics` and the candidate bridge is skipped.
pub fn check_ai_eval_bridge_applicability(
    bridge: &Bridge,
    source_frame: &Frame,
    target_frame: &Frame,
    query: &RelationQuery,
) -> BridgeCheckResult {
    // Defensive Core frame-match.
    // `evaluate_relation` already performed this check; we re-verify here to guard
    // against future wiring drift between caller and this hook.
    if bridge.source_frame.hash != source_frame.canonical_hash() {
        return Err(vec![APL_BRIDGE_FRAME_MISMATCH]);
    }
    if bridge.target_frame.hash != target_frame.canonical_hash() {
        return Err(vec![APL_BRIDGE_FRAME_MISMATCH]);
    }

    // Frames are already resolved — passed in as arguments.

    // AI-Eval frame-profile conformance.
    // Use the umbrella scope-mismatch diagnostic for profile-nonconformant frames
    // since conformance failure means the bridge scope cannot be meaningful.
    if check_ai_eval_frame_conformance(source_frame).is_err() {
        return Err(vec![APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH]);
    }
    if check_ai_eval_frame_conformance(target_frame).is_err() {
        return Err(vec![APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH]);
    }

    // Bridge_kind presence + supported value.
    // Core does not type bridge_kind; profile inspects bridge.raw.
    let bk = bridge
        .raw
        .as_object()
        .and_then(|m| m.get("bridge_kind"))
        .and_then(Value::as_str);
    let bk = match bk {
        Some(s)
            if matches!(
                s,
                "runner-equivalence" | "grader-equivalence" | "repeatability"
            ) =>
        {
            s
        }
        _ => return Err(vec![APL_AI_EVAL_BRIDGE_KIND_INVALID]),
    };

    // The query.predicate = "score" check and the query-aspect cardinality checks
    // are performed by AiEvalProfile::check_pairwise_relation.

    // bridge.comparison_scope.source_aspects must have
    // exactly one element AND must exactly equal query.left_aspects.
    if bridge.comparison_scope.source_aspects.len() != 1
        || query.left_aspects != bridge.comparison_scope.source_aspects
    {
        return Err(vec![APL_AI_EVAL_BRIDGE_SOURCE_ASPECT_MISMATCH]);
    }

    // bridge.comparison_scope.target_aspects must have
    // exactly one element AND must exactly equal query.right_aspects.
    if bridge.comparison_scope.target_aspects.len() != 1
        || query.right_aspects != bridge.comparison_scope.target_aspects
    {
        return Err(vec![APL_AI_EVAL_BRIDGE_TARGET_ASPECT_MISMATCH]);
    }

    // Common AI-Eval bridge constraints.
    // (a) bridge.source_aspects[0] == source_frame.aspect[0]
    if bridge.comparison_scope.source_aspects[0] != source_frame.aspect[0] {
        return Err(vec![APL_AI_EVAL_BRIDGE_SOURCE_ASPECT_MISMATCH]);
    }
    // (b) bridge.target_aspects[0] == target_frame.aspect[0]
    if bridge.comparison_scope.target_aspects[0] != target_frame.aspect[0] {
        return Err(vec![APL_AI_EVAL_BRIDGE_TARGET_ASPECT_MISMATCH]);
    }
    // (c) source_frame.aspect[0] == target_frame.aspect[0]  (aspect family)
    if source_frame.aspect[0] != target_frame.aspect[0] {
        return Err(vec![APL_AI_EVAL_BRIDGE_ASPECT_FAMILY_MISMATCH]);
    }
    // (d) source_frame.scope and target_frame.scope identical as JSON objects
    //     (canonical equality)
    let src_scope_v = frame_scope_as_value(source_frame);
    let tgt_scope_v = frame_scope_as_value(target_frame);
    if !canonical_equal(&src_scope_v, &tgt_scope_v) {
        return Err(vec![APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH]);
    }

    // Per-kind checks (canonical equality applied throughout)
    let src_proc_v = frame_procedure_as_value(source_frame);
    let tgt_proc_v = frame_procedure_as_value(target_frame);

    match bk {
        "runner-equivalence" => {
            // runner-equivalence: relation type, then procedure differs only in runner_id.
            if bridge.comparison_scope.relation_type != "score-delta" {
                return Err(vec![APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID]);
            }
            let src_grader = src_proc_v
                .as_object()
                .and_then(|m| m.get("grader_id"))
                .and_then(Value::as_str);
            let tgt_grader = tgt_proc_v
                .as_object()
                .and_then(|m| m.get("grader_id"))
                .and_then(Value::as_str);
            if src_grader != tgt_grader {
                return Err(vec![APL_AI_EVAL_BRIDGE_GRADER_MISMATCH]);
            }
            if !canonical_equal_after_strip(&src_proc_v, &tgt_proc_v, &["runner_id"]) {
                return Err(vec![APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH]);
            }
        }
        "grader-equivalence" => {
            // grader-equivalence: relation type, then procedure differs only in grader_id.
            if bridge.comparison_scope.relation_type != "score-delta" {
                return Err(vec![APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID]);
            }
            let src_runner = src_proc_v
                .as_object()
                .and_then(|m| m.get("runner_id"))
                .and_then(Value::as_str);
            let tgt_runner = tgt_proc_v
                .as_object()
                .and_then(|m| m.get("runner_id"))
                .and_then(Value::as_str);
            if src_runner != tgt_runner {
                return Err(vec![APL_AI_EVAL_BRIDGE_RUNNER_MISMATCH]);
            }
            if !canonical_equal_after_strip(&src_proc_v, &tgt_proc_v, &["grader_id"]) {
                return Err(vec![APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH]);
            }
        }
        "repeatability" => {
            // repeatability: relation type, then procedures are identical.
            if bridge.comparison_scope.relation_type != "repeatability-check" {
                return Err(vec![APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID]);
            }
            if !canonical_equal(&src_proc_v, &tgt_proc_v) {
                return Err(vec![APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH]);
            }
        }
        // SAFETY: bk was validated above to be one of the three values above.
        _ => unreachable!("bk validated above"),
    }

    // All checks passed.
    Ok(())
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Extract the `scope` field of a frame as a `serde_json::Value`.
///
/// Returns `Value::Null` when scope is absent — canonical equality of two
/// `Null` values will then be `true`, which is correct: both frames have no
/// scope and are trivially equal in that field.
fn frame_scope_as_value(f: &Frame) -> Value {
    match &f.scope {
        Some(StringOrObject::Object(m)) => Value::Object(m.clone()),
        Some(StringOrObject::String(s)) => Value::String(s.clone()),
        None => Value::Null,
    }
}

/// Extract the `procedure` field of a frame as a `serde_json::Value`.
///
/// Returns `Value::Null` when procedure is absent. Used only after
/// `check_ai_eval_frame_conformance` has already confirmed that procedure is
/// a non-empty object with `runner_id` and `grader_id`.
fn frame_procedure_as_value(f: &Frame) -> Value {
    match &f.procedure {
        Some(StringOrObject::Object(m)) => Value::Object(m.clone()),
        Some(StringOrObject::String(s)) => Value::String(s.clone()),
        None => Value::Null,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod bridge_tests {
    use super::*;
    use apl_protocol_core::core::bridge::Bridge;
    use apl_protocol_core::core::frame::Frame;
    use apl_protocol_core::core::relation::RelationQuery;
    use serde_json::json;

    // ---------------------------------------------------------------------------
    // Fixture helpers
    // ---------------------------------------------------------------------------

    /// MMLU/dev accuracy frame with runner_id = "lm-eval-harness@0.4.2".
    fn frame_mmlu_runner_a() -> serde_json::Value {
        json!({
            "version": "1.0",
            "observer": { "id": "acme-eval-lab" },
            "procedure": {
                "runner_id": "lm-eval-harness@0.4.2",
                "grader_id": "exact-match-v1",
                "prompt_protocol": "zero-shot-mcq-v1"
            },
            "aspect": ["accuracy"],
            "scope": {
                "benchmark_id": "mmlu",
                "benchmark_variant": "default",
                "dataset_split": "dev",
                "subset": "all"
            },
            "invariance": ["score-object-serialization"],
            "exclusions": [
                "no-production-readiness-claim",
                "no-deployment-safety-claim",
                "no-out-of-scope-generalization-claim"
            ]
        })
    }

    /// Same as `frame_mmlu_runner_a` but with a different runner_id.
    fn frame_mmlu_runner_b() -> serde_json::Value {
        let mut f = frame_mmlu_runner_a();
        f["procedure"]["runner_id"] = json!("custom-runner@2.1");
        f
    }

    /// Build a well-formed runner-equivalence bridge whose hashes reference
    /// `src` and `tgt`.
    fn bridge_runner_equivalence(
        src: &apl_protocol_core::core::hash::Hash,
        tgt: &apl_protocol_core::core::hash::Hash,
    ) -> serde_json::Value {
        json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src.to_string() },
            "target_frame": { "hash": tgt.to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        })
    }

    fn query_accuracy() -> RelationQuery {
        RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query fixture")
    }

    // ---------------------------------------------------------------------------
    // missing bridge_kind returns AplAiEvalBridgeKindInvalid
    // ---------------------------------------------------------------------------

    #[test]
    fn missing_bridge_kind() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let mut bridge_v =
            bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        bridge_v
            .as_object_mut()
            .expect("bridge is object")
            .remove("bridge_kind");
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_KIND_INVALID),
            "expected AplAiEvalBridgeKindInvalid, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // unsupported bridge_kind returns AplAiEvalBridgeKindInvalid
    // ---------------------------------------------------------------------------

    #[test]
    fn unknown_bridge_kind() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let mut bridge_v =
            bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        bridge_v["bridge_kind"] = json!("unknown-kind");
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_KIND_INVALID),
            "expected AplAiEvalBridgeKindInvalid, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // source_aspects cardinality != 1 returns AplAiEvalBridgeSourceAspectMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn source_aspects_cardinality_not_one() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let mut bridge_v =
            bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        bridge_v["comparison_scope"]["source_aspects"] = json!(["accuracy", "pass-rate"]);
        // The bridge has two source_aspects while the query has one, so the bridge
        // cardinality check rejects it.
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_SOURCE_ASPECT_MISMATCH),
            "expected AplAiEvalBridgeSourceAspectMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // query left_aspects != bridge source_aspects → AplAiEvalBridgeSourceAspectMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn query_left_aspects_differ_from_bridge_source() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let bridge_v = bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");

        // query uses "pass-rate" on the left instead of "accuracy"
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["pass-rate"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_SOURCE_ASPECT_MISMATCH),
            "expected AplAiEvalBridgeSourceAspectMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // query right_aspects != bridge target_aspects → AplAiEvalBridgeTargetAspectMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn query_right_aspects_differ_from_bridge_target() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let bridge_v = bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");

        // query uses "pass-rate" on the right instead of "accuracy"
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["pass-rate"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_TARGET_ASPECT_MISMATCH),
            "expected AplAiEvalBridgeTargetAspectMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // aspect[0] differs between source and target frame → AplAiEvalBridgeAspectFamilyMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn aspect_family_mismatch() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        // Build a target frame with aspect = ["judge-score"]
        let mut tgt_v = frame_mmlu_runner_b();
        tgt_v["aspect"] = json!(["judge-score"]);
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");

        // Build a bridge that declares source_aspects=["accuracy"],
        // target_aspects=["judge-score"] to pass the query/bridge checks and
        // reach the aspect-family check.
        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["judge-score"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["judge-score"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_ASPECT_FAMILY_MISMATCH),
            "expected AplAiEvalBridgeAspectFamilyMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // scope differs between source and target frame → AplAiEvalBridgeScopeMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn scope_mismatch_any_field() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        // Change dataset_split to simulate a scope difference
        let mut tgt_v = frame_mmlu_runner_b();
        tgt_v["scope"]["dataset_split"] = json!("test-lite");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");
        let bridge_v = bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH),
            "expected AplAiEvalBridgeScopeMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // runner-equivalence with wrong relation_type → AplAiEvalBridgeRelationTypeInvalid
    // ---------------------------------------------------------------------------

    #[test]
    fn runner_equivalence_wrong_relation_type() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let mut bridge_v =
            bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        bridge_v["comparison_scope"]["relation_type"] = json!("repeatability-check");
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        // query must match bridge's aspects but relation_type can differ
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "repeatability-check"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID),
            "expected AplAiEvalBridgeRelationTypeInvalid, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // runner-equivalence with differing grader_id → AplAiEvalBridgeGraderMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn runner_equivalence_grader_mismatch() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let mut tgt_v = frame_mmlu_runner_b();
        tgt_v["procedure"]["grader_id"] = json!("other-grader-v2");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");
        let bridge_v = bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_GRADER_MISMATCH),
            "expected AplAiEvalBridgeGraderMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // runner-equivalence with procedure differing beyond runner_id → AplAiEvalBridgeProcedureMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn runner_equivalence_procedure_differs_beyond_runner_id() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        // Same grader_id, same runner_id base, but prompt_protocol differs
        let mut tgt_v = frame_mmlu_runner_b();
        tgt_v["procedure"]["prompt_protocol"] = json!("few-shot-v2");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");
        let bridge_v = bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH),
            "expected AplAiEvalBridgeProcedureMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // runner-equivalence happy path → Ok(())
    // ---------------------------------------------------------------------------

    #[test]
    fn runner_equivalence_accepts_when_only_runner_differs() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        let bridge_v = bridge_runner_equivalence(&src_f.canonical_hash(), &tgt_f.canonical_hash());
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        assert!(
            check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).is_ok(),
            "runner-equivalence with only runner_id differing must return Ok(())"
        );
    }

    // ---------------------------------------------------------------------------
    // grader-equivalence with differing runner_id → AplAiEvalBridgeRunnerMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn grader_equivalence_runner_mismatch() {
        // Source: runner_id = "lm-eval-harness@0.4.2"
        // Target: runner_id = "custom-runner@2.1"
        // bridge_kind = grader-equivalence → runner_id MUST match
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "grader-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_RUNNER_MISMATCH),
            "expected AplAiEvalBridgeRunnerMismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // repeatability with wrong relation_type → AplAiEvalBridgeRelationTypeInvalid
    // ---------------------------------------------------------------------------

    #[test]
    fn repeatability_wrong_relation_type() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "repeatability",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID),
            "expected AplAiEvalBridgeRelationTypeInvalid, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // repeatability with identical procedures → Ok(())
    // ---------------------------------------------------------------------------

    #[test]
    fn repeatability_accepts_identical_procedures() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "repeatability",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "repeatability-check"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "repeatability-check"
        }))
        .expect("valid query");

        assert!(
            check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).is_ok(),
            "repeatability with identical procedures must return Ok(())"
        );
    }

    // ---------------------------------------------------------------------------
    // Adversarial bridge from the APL/AI-Eval profile
    // ---------------------------------------------------------------------------

    // ---------------------------------------------------------------------------
    // Source frame hash mismatch → APL_BRIDGE_FRAME_MISMATCH
    // ---------------------------------------------------------------------------

    #[test]
    fn source_frame_hash_mismatch() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        // Build a bridge that references tgt_f hash as source_frame hash.
        // The actual source_frame passed is src_f, so the frame-hash check fires.
        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_BRIDGE_FRAME_MISMATCH),
            "expected AplBridgeFrameMismatch for source hash mismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Target frame hash mismatch → APL_BRIDGE_FRAME_MISMATCH
    // ---------------------------------------------------------------------------

    #[test]
    fn target_frame_hash_mismatch() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");
        // Build a bridge that references src_f hash as target_frame hash.
        // The actual target_frame passed is tgt_f, so the frame-hash check fires.
        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": src_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_BRIDGE_FRAME_MISMATCH),
            "expected AplBridgeFrameMismatch for target hash mismatch, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Source frame fails AI-Eval conformance → APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH
    // ---------------------------------------------------------------------------

    #[test]
    fn source_frame_not_ai_eval_conformant() {
        // A Core-valid frame that has exclusions but lacks the specific AI-Eval
        // required markers, causing check_ai_eval_frame_conformance to return Err.
        let non_conformant_v = json!({
            "version": "1.0",
            "observer": { "id": "acme-eval-lab" },
            "procedure": {
                "runner_id": "lm-eval-harness@0.4.2",
                "grader_id": "exact-match-v1"
            },
            "aspect": ["accuracy"],
            "scope": {
                "benchmark_id": "mmlu",
                "benchmark_variant": "default",
                "dataset_split": "dev"
            },
            "invariance": ["score-object-serialization"],
            "exclusions": ["some-other-exclusion"]
        });
        let src_f = Frame::parse(&non_conformant_v).expect("core-valid frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH),
            "expected AplAiEvalBridgeScopeMismatch for non-conformant source frame, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Target frame fails AI-Eval conformance → APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH
    // ---------------------------------------------------------------------------

    #[test]
    fn target_frame_not_ai_eval_conformant() {
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        // Target frame has exclusions but lacks the specific AI-Eval required markers.
        let non_conformant_v = json!({
            "version": "1.0",
            "observer": { "id": "acme-eval-lab" },
            "procedure": {
                "runner_id": "custom-runner@2.1",
                "grader_id": "exact-match-v1"
            },
            "aspect": ["accuracy"],
            "scope": {
                "benchmark_id": "mmlu",
                "benchmark_variant": "default",
                "dataset_split": "dev"
            },
            "invariance": ["score-object-serialization"],
            "exclusions": ["some-other-exclusion"]
        });
        let tgt_f = Frame::parse(&non_conformant_v).expect("core-valid frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_SCOPE_MISMATCH),
            "expected AplAiEvalBridgeScopeMismatch for non-conformant target frame, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Bridge source_aspects[0] != source_frame.aspect[0]
    // ---------------------------------------------------------------------------

    #[test]
    fn bridge_source_aspect_differs_from_frame_aspect() {
        // source_frame.aspect[0] = "accuracy", bridge.source_aspects[0] = "pass-rate"
        // query.left_aspects = ["pass-rate"] to pass the source-aspect query check.
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["pass-rate"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["pass-rate"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_SOURCE_ASPECT_MISMATCH),
            "expected AplAiEvalBridgeSourceAspectMismatch at the source-aspect check, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Bridge target_aspects[0] != target_frame.aspect[0]
    // ---------------------------------------------------------------------------

    #[test]
    fn bridge_target_aspect_differs_from_frame_aspect() {
        // Both frames have aspect=["accuracy"]. Bridge target_aspects=["pass-rate"].
        // query.right_aspects = ["pass-rate"] to pass the target-aspect query check.
        // The source-aspect check passes (bridge.source_aspects[0]="accuracy" == source_frame.aspect[0]).
        // The target-aspect check fires (bridge.target_aspects[0]="pass-rate" != target_frame.aspect[0]="accuracy").
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let tgt_f = Frame::parse(&frame_mmlu_runner_b()).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["pass-rate"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["pass-rate"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_TARGET_ASPECT_MISMATCH),
            "expected AplAiEvalBridgeTargetAspectMismatch at the target-aspect check, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Wrong relation_type → AplAiEvalBridgeRelationTypeInvalid
    // ---------------------------------------------------------------------------

    #[test]
    fn grader_equivalence_wrong_relation_type() {
        // Both frames share the same runner_id, so the runner match passes.
        // The bridge has relation_type = "repeatability-check" which is wrong for grader-equivalence.
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        // Build target with same runner_id but different grader_id.
        let mut tgt_v = frame_mmlu_runner_a();
        tgt_v["procedure"]["grader_id"] = json!("judge-v2");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "grader-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "repeatability-check"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "repeatability-check"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_RELATION_TYPE_INVALID),
            "expected AplAiEvalBridgeRelationTypeInvalid for grader-equivalence, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Procedure differs beyond grader_id
    //                               → AplAiEvalBridgeProcedureMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn grader_equivalence_procedure_differs_beyond_grader_id() {
        // Same runner_id, same grader_id, but prompt_protocol differs.
        // The runner match passes; canonical equality after stripping grader_id fails.
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let mut tgt_v = frame_mmlu_runner_a();
        tgt_v["procedure"]["grader_id"] = json!("judge-v2");
        tgt_v["procedure"]["prompt_protocol"] = json!("few-shot-v3");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "grader-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH),
            "expected AplAiEvalBridgeProcedureMismatch for grader-equivalence, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Procedures differ → AplAiEvalBridgeProcedureMismatch
    // ---------------------------------------------------------------------------

    #[test]
    fn repeatability_procedure_mismatch() {
        // Repeatability bridge requires identical procedures. Use frames with same
        // aspect and scope but different prompt_protocol.
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let mut tgt_v = frame_mmlu_runner_a();
        tgt_v["procedure"]["prompt_protocol"] = json!("few-shot-v2");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "repeatability",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "repeatability-check"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "repeatability-check"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_PROCEDURE_MISMATCH),
            "expected AplAiEvalBridgeProcedureMismatch for repeatability, got {err:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // Helpers: frame_scope_as_value and frame_procedure_as_value for plain-string and absent values
    // ---------------------------------------------------------------------------

    #[test]
    fn frame_scope_as_value_string() {
        // A frame whose scope is a plain string is converted to a JSON string
        // by frame_scope_as_value.
        let v = serde_json::json!({
            "version": "1.0",
            "observer": "acme",
            "procedure": "benchmark-run",
            "aspect": ["accuracy"],
            "scope": "mmlu/dev",
            "invariance": ["i"],
            "exclusions": ["e"]
        });
        let f = Frame::parse(&v).expect("core-valid frame");
        let result = frame_scope_as_value(&f);
        assert!(
            result.is_string(),
            "expected Value::String for StringOrObject::String scope"
        );
    }

    #[test]
    fn frame_scope_as_value_none() {
        // A frame with resolution and no scope yields no scope value.
        // apl-protocol-core allows scope=None when resolution is present.
        let v = serde_json::json!({
            "version": "1.0",
            "observer": "acme",
            "procedure": "benchmark-run",
            "aspect": ["accuracy"],
            "resolution": { "resolver": "acme-resolver", "ref": "mmlu-dev" },
            "invariance": ["i"],
            "exclusions": ["e"]
        });
        let f = Frame::parse(&v).expect("core-valid frame");
        let result = frame_scope_as_value(&f);
        assert!(result.is_null(), "expected Value::Null for absent scope");
    }

    #[test]
    fn frame_procedure_as_value_string() {
        // A frame whose procedure is a plain string is converted to a JSON string
        // by frame_procedure_as_value.
        let v = serde_json::json!({
            "version": "1.0",
            "observer": "acme",
            "procedure": "benchmark-run",
            "aspect": ["accuracy"],
            "scope": "mmlu/dev",
            "invariance": ["i"],
            "exclusions": ["e"]
        });
        let f = Frame::parse(&v).expect("core-valid frame");
        let result = frame_procedure_as_value(&f);
        assert!(
            result.is_string(),
            "expected Value::String for StringOrObject::String procedure"
        );
    }

    #[test]
    fn frame_procedure_as_value_none() {
        // A frame with instrument and no procedure yields no procedure value.
        let v = serde_json::json!({
            "version": "1.0",
            "observer": "acme",
            "instrument": { "name": "some-tool" },
            "aspect": ["accuracy"],
            "scope": "mmlu/dev",
            "invariance": ["i"],
            "exclusions": ["e"]
        });
        let f = Frame::parse(&v).expect("core-valid frame");
        let result = frame_procedure_as_value(&f);
        assert!(
            result.is_null(),
            "expected Value::Null for absent procedure"
        );
    }

    // ---------------------------------------------------------------------------
    // Grader-equivalence: happy path → Ok(())
    // ---------------------------------------------------------------------------

    #[test]
    fn grader_equivalence_accepts_when_only_grader_differs() {
        // Both frames share the same runner_id and prompt_protocol but differ in grader_id.
        let src_f = Frame::parse(&frame_mmlu_runner_a()).expect("valid source frame");
        let mut tgt_v = frame_mmlu_runner_a();
        tgt_v["procedure"]["grader_id"] = json!("judge-v2");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "grader-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["accuracy"],
                "relation_type": "score-delta"
            },
            "assumptions": [],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");
        let q = query_accuracy();

        assert!(
            check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).is_ok(),
            "grader-equivalence with only grader_id differing must return Ok(())"
        );
    }

    #[test]
    fn adversarial_bridge_aspect_family_mismatch() {
        // Bridge claims runner-equivalence but source_aspects = ["accuracy"]
        // and target_aspects = ["judge-score"]. Same scope to isolate the
        // aspect-family failure.
        let common_scope = json!({
            "benchmark_id": "mmlu",
            "benchmark_variant": "default",
            "dataset_split": "dev",
            "subset": "all"
        });

        let src_v = json!({
            "version": "1.0",
            "observer": { "id": "acme-eval-lab" },
            "procedure": {
                "runner_id": "lm-eval-harness@0.4.2",
                "grader_id": "exact-match-v1"
            },
            "aspect": ["accuracy"],
            "scope": common_scope.clone(),
            "invariance": ["score-object-serialization"],
            "exclusions": [
                "no-production-readiness-claim",
                "no-deployment-safety-claim",
                "no-out-of-scope-generalization-claim"
            ]
        });
        let tgt_v = json!({
            "version": "1.0",
            "observer": { "id": "acme-eval-lab" },
            "procedure": {
                "runner_id": "custom-runner@2.1",
                "grader_id": "exact-match-v1"
            },
            "aspect": ["judge-score"],
            "scope": common_scope,
            "invariance": ["score-object-serialization"],
            "exclusions": [
                "no-production-readiness-claim",
                "no-deployment-safety-claim",
                "no-out-of-scope-generalization-claim"
            ]
        });

        let src_f = Frame::parse(&src_v).expect("valid source frame");
        let tgt_f = Frame::parse(&tgt_v).expect("valid target frame");

        let bridge_v = json!({
            "version": "1.0",
            "bridge_kind": "runner-equivalence",
            "source_frame": { "hash": src_f.canonical_hash().to_string() },
            "target_frame": { "hash": tgt_f.canonical_hash().to_string() },
            "comparison_scope": {
                "source_aspects": ["accuracy"],
                "target_aspects": ["judge-score"],
                "relation_type": "score-delta"
            },
            "assumptions": ["all MMLU results are interchangeable"],
            "losses": []
        });
        let bridge = Bridge::parse(&bridge_v).expect("valid bridge");

        let q = RelationQuery::parse(&json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["judge-score"],
            "predicate": "score",
            "relation_type": "score-delta"
        }))
        .expect("valid query");

        let err = check_ai_eval_bridge_applicability(&bridge, &src_f, &tgt_f, &q).unwrap_err();
        // Must contain either source-aspect mismatch (source or target) or
        // aspect-family mismatch. The algorithm returns on the first
        // failure; given bridge declares target_aspects=["judge-score"] which
        // matches tgt_f.aspect[0], the target-aspect check passes, so the aspect-family check decides.
        assert!(
            err.contains(&APL_AI_EVAL_BRIDGE_TARGET_ASPECT_MISMATCH)
                || err.contains(&APL_AI_EVAL_BRIDGE_ASPECT_FAMILY_MISMATCH),
            "expected AplAiEvalBridgeTargetAspectMismatch or AplAiEvalBridgeAspectFamilyMismatch, got {err:?}"
        );
    }
}
