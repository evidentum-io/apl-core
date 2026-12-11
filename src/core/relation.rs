//! Pairwise relation query parsing.
//!
//! This module implements structural-and-typing validation for the
//! `RelationQuery` input to the pairwise verifier.  It does **not** perform
//! subset checks against claim `aspect_refs`, or predicate / relation-type
//! matching against receipts — those belong to the pairwise algorithm
//! in `evaluate_relation`.
//!
//! # Critical contract
//!
//! [`RelationQuery::parse`] returns either a fully structurally-valid
//! [`RelationQuery`] or a [`RelationQueryParseError`] that identifies exactly
//! which invalidity condition was encountered.

use std::collections::HashSet;

use serde_json::Value;

// ---------------------------------------------------------------------------
// Public data structures
// ---------------------------------------------------------------------------

/// Pairwise relation query.
///
/// [`RelationQuery::parse`] guarantees structural-and-typing validity; because
/// the fields are public, [`RelationQuery::validate`] re-checks the same rules
/// for hand-built values.  Subset and match checks against claim data are
/// performed by `evaluate_relation` (the aspect-subset and predicate-match preconditions of the pairwise algorithm).
///
/// # Ordering
///
/// `left_aspects` and `right_aspects` preserve input ordering.  `evaluate_relation`
/// converts them to sets at check time; the ordering here is retained for
/// deterministic diagnostics only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationQuery {
    /// Non-empty, unique list of aspect identifiers for the left receipt.
    pub left_aspects: Vec<String>,
    /// Non-empty, unique list of aspect identifiers for the right receipt.
    pub right_aspects: Vec<String>,
    /// Required predicate string; non-empty.
    pub predicate: String,
    /// Required relation-type string; non-empty.
    pub relation_type: String,
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Parse errors for [`RelationQuery`].
///
/// Each variant maps to exactly one invalidity condition of a relation query.
/// `evaluate_relation` translates these into
/// `FailureClass` and `Diagnostic` entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelationQueryParseError {
    /// The input JSON value is not an object.
    QueryNotObject,
    /// The `left_aspects` field is absent.
    LeftAspectsMissing,
    /// The `left_aspects` field is present but invalid: not an array, empty
    /// array, contains a non-string, contains an empty string, or contains
    /// duplicate entries.
    LeftAspectsInvalid,
    /// The `right_aspects` field is absent.
    RightAspectsMissing,
    /// The `right_aspects` field is present but invalid: not an array, empty
    /// array, contains a non-string, contains an empty string, or contains
    /// duplicate entries.
    RightAspectsInvalid,
    /// The `predicate` field is absent.
    PredicateMissing,
    /// The `predicate` field is present but not a non-empty string.
    PredicateInvalid,
    /// The `relation_type` field is absent.
    RelationTypeMissing,
    /// The `relation_type` field is present but not a non-empty string.
    RelationTypeInvalid,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

impl RelationQuery {
    /// Parse a JSON value into a [`RelationQuery`].
    ///
    /// This method validates only the query itself (types, non-emptiness,
    /// uniqueness).  Subset / match checks against claims are performed by
    /// `evaluate_relation` in the aspect-subset and predicate-match preconditions of the pairwise algorithm.
    ///
    /// # Errors
    ///
    /// Returns a [`RelationQueryParseError`] describing exactly which
    /// invalidity condition was encountered.
    ///
    /// # Examples
    ///
    /// ```
    /// use apl_protocol_core::core::relation::{RelationQuery, RelationQueryParseError};
    /// use serde_json::json;
    ///
    /// let v = json!({
    ///     "left_aspects":  ["accuracy"],
    ///     "right_aspects": ["accuracy"],
    ///     "predicate":     "score",
    ///     "relation_type": "score-delta"
    /// });
    /// let q = RelationQuery::parse(&v).unwrap();
    /// assert_eq!(q.predicate, "score");
    /// assert_eq!(q.relation_type, "score-delta");
    ///
    /// let bad = json!("not-an-object");
    /// assert_eq!(
    ///     RelationQuery::parse(&bad),
    ///     Err(RelationQueryParseError::QueryNotObject)
    /// );
    /// ```
    pub fn parse(v: &Value) -> Result<Self, RelationQueryParseError> {
        use RelationQueryParseError::{
            LeftAspectsMissing, PredicateInvalid, PredicateMissing, QueryNotObject,
            RelationTypeInvalid, RelationTypeMissing, RightAspectsMissing,
        };

        let obj = v.as_object().ok_or(QueryNotObject)?;

        let left_aspects = parse_unique_nonempty_string_array(
            obj.get("left_aspects").ok_or(LeftAspectsMissing)?,
            RelationQueryParseError::LeftAspectsInvalid,
        )?;

        let right_aspects = parse_unique_nonempty_string_array(
            obj.get("right_aspects").ok_or(RightAspectsMissing)?,
            RelationQueryParseError::RightAspectsInvalid,
        )?;

        let predicate = obj
            .get("predicate")
            .ok_or(PredicateMissing)?
            .as_str()
            .ok_or(PredicateInvalid)?
            .to_owned();
        if predicate.is_empty() {
            return Err(PredicateInvalid);
        }

        let relation_type = obj
            .get("relation_type")
            .ok_or(RelationTypeMissing)?
            .as_str()
            .ok_or(RelationTypeInvalid)?
            .to_owned();
        if relation_type.is_empty() {
            return Err(RelationTypeInvalid);
        }

        Ok(Self {
            left_aspects,
            right_aspects,
            predicate,
            relation_type,
        })
    }

    /// Check the structural invariants of an already constructed query.
    ///
    /// All fields are public, so a query built without [`RelationQuery::parse`]
    /// may violate the query rules. This is the
    /// single check of those rules: the pairwise verifier calls it on every
    /// query it receives.
    ///
    /// # Errors
    ///
    /// Returns the [`RelationQueryParseError`] variant for the first violated
    /// rule (`LeftAspectsInvalid`, `RightAspectsInvalid`, `PredicateInvalid`,
    /// `RelationTypeInvalid`).
    ///
    /// # Examples
    ///
    /// ```
    /// use apl_protocol_core::core::relation::{RelationQuery, RelationQueryParseError};
    ///
    /// let q = RelationQuery {
    ///     left_aspects: vec![],
    ///     right_aspects: vec!["a".to_owned()],
    ///     predicate: "p".to_owned(),
    ///     relation_type: "t".to_owned(),
    /// };
    /// assert_eq!(q.validate(), Err(RelationQueryParseError::LeftAspectsInvalid));
    /// ```
    pub fn validate(&self) -> Result<(), RelationQueryParseError> {
        use RelationQueryParseError::{
            LeftAspectsInvalid, PredicateInvalid, RelationTypeInvalid, RightAspectsInvalid,
        };
        if !is_unique_nonempty(&self.left_aspects) {
            return Err(LeftAspectsInvalid);
        }
        if !is_unique_nonempty(&self.right_aspects) {
            return Err(RightAspectsInvalid);
        }
        if self.predicate.is_empty() {
            return Err(PredicateInvalid);
        }
        if self.relation_type.is_empty() {
            return Err(RelationTypeInvalid);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Parse a JSON value as a non-empty array of unique, non-empty strings.
///
/// Returns `err` if any of the following conditions are violated:
/// - The value is not a JSON array.
/// - The array is empty.
/// - Any element is not a string.
/// - Any element is an empty string.
/// - Any element is a duplicate of a previously seen element.
fn parse_unique_nonempty_string_array(
    v: &Value,
    err: RelationQueryParseError,
) -> Result<Vec<String>, RelationQueryParseError> {
    let arr = v.as_array().ok_or_else(|| err.clone())?;
    let out = arr
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<Vec<String>>>()
        .ok_or_else(|| err.clone())?;
    if is_unique_nonempty(&out) {
        Ok(out)
    } else {
        Err(err)
    }
}

/// `true` if the list is non-empty and holds only unique, non-empty strings.
fn is_unique_nonempty(items: &[String]) -> bool {
    if items.is_empty() {
        return false;
    }
    let mut seen = HashSet::with_capacity(items.len());
    items
        .iter()
        .all(|s| !s.is_empty() && seen.insert(s.as_str()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base() -> serde_json::Value {
        json!({
            "left_aspects": ["accuracy"],
            "right_aspects": ["accuracy"],
            "predicate": "score",
            "relation_type": "score-delta"
        })
    }

    #[test]
    fn accepts_minimal() {
        let q = RelationQuery::parse(&base()).unwrap();
        assert_eq!(q.left_aspects, vec!["accuracy".to_owned()]);
        assert_eq!(q.right_aspects, vec!["accuracy".to_owned()]);
        assert_eq!(q.predicate, "score");
        assert_eq!(q.relation_type, "score-delta");
    }

    #[test]
    fn validate_accepts_parsed_query_and_rejects_hand_built_violations() {
        let q = RelationQuery::parse(&base()).unwrap();
        assert_eq!(q.validate(), Ok(()));

        let mut bad = q.clone();
        bad.left_aspects.clear();
        assert_eq!(
            bad.validate(),
            Err(RelationQueryParseError::LeftAspectsInvalid)
        );
        let mut bad = q.clone();
        bad.right_aspects = vec!["a".to_owned(), "a".to_owned()];
        assert_eq!(
            bad.validate(),
            Err(RelationQueryParseError::RightAspectsInvalid)
        );
        let mut bad = q.clone();
        bad.left_aspects = vec![String::new()];
        assert_eq!(
            bad.validate(),
            Err(RelationQueryParseError::LeftAspectsInvalid)
        );
        let mut bad = q.clone();
        bad.predicate.clear();
        assert_eq!(
            bad.validate(),
            Err(RelationQueryParseError::PredicateInvalid)
        );
        let mut bad = q;
        bad.relation_type.clear();
        assert_eq!(
            bad.validate(),
            Err(RelationQueryParseError::RelationTypeInvalid)
        );
    }

    #[test]
    fn non_object() {
        assert_eq!(
            RelationQuery::parse(&json!("x")),
            Err(RelationQueryParseError::QueryNotObject)
        );
    }

    #[test]
    fn left_aspects_missing() {
        let mut v = base();
        v.as_object_mut().unwrap().remove("left_aspects");
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::LeftAspectsMissing)
        );
    }

    #[test]
    fn left_aspects_empty() {
        let mut v = base();
        v["left_aspects"] = json!([]);
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::LeftAspectsInvalid)
        );
    }

    #[test]
    fn left_aspects_duplicate() {
        let mut v = base();
        v["left_aspects"] = json!(["a", "a"]);
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::LeftAspectsInvalid)
        );
    }

    #[test]
    fn right_aspects_empty_entry() {
        let mut v = base();
        v["right_aspects"] = json!([""]);
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::RightAspectsInvalid)
        );
    }

    #[test]
    fn predicate_missing() {
        let mut v = base();
        v.as_object_mut().unwrap().remove("predicate");
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::PredicateMissing)
        );
    }

    #[test]
    fn predicate_empty() {
        let mut v = base();
        v["predicate"] = json!("");
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::PredicateInvalid)
        );
    }

    #[test]
    fn predicate_not_string() {
        let mut v = base();
        v["predicate"] = json!(42);
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::PredicateInvalid)
        );
    }

    #[test]
    fn relation_type_missing() {
        let mut v = base();
        v.as_object_mut().unwrap().remove("relation_type");
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::RelationTypeMissing)
        );
    }

    #[test]
    fn relation_type_empty() {
        let mut v = base();
        v["relation_type"] = json!("");
        assert_eq!(
            RelationQuery::parse(&v),
            Err(RelationQueryParseError::RelationTypeInvalid)
        );
    }

    #[test]
    fn multiple_aspects_preserve_order() {
        let mut v = base();
        v["left_aspects"] = json!(["a", "b", "c"]);
        let q = RelationQuery::parse(&v).unwrap();
        assert_eq!(
            q.left_aspects,
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]
        );
    }
}
