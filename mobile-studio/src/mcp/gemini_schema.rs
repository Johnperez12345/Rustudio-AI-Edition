//! Loss-aware adapter from the MCP tool schemas to Gemini function declarations.
//!
//! Gemini's function declaration schema supports only a subset of JSON Schema.
//! CI regression coverage exercises schema cleanup and argument restoration.
//! This adapter recursively sanitizes tool parameters, converts free-form
//! objects and multi-branch unions to JSON strings when needed, and restores
//! their original JSON values before dispatch. It refuses schema intersections
//! it cannot preserve without changing meaning.

use serde_json::{json, Map, Value};

const NO_ARGS: &str = "__mobile_studio_no_args";
const FREEFORM_MARKER: &str = "[MOBILE_STUDIO_FREEFORM_JSON_OBJECT]";
const UNION_MARKER: &str = "[MOBILE_STUDIO_JSON_UNION]";

pub fn sanitize_schema(schema: &Value) -> Result<Value, String> {
    sanitize(schema)
}

fn sanitize(schema: &Value) -> Result<Value, String> {
    let Some(input) = schema.as_object() else {
        return Ok(schema.clone());
    };

    let mut base = input.clone();
    if base.get("type").and_then(Value::as_str) == Some("null") {
        return Err("null-only schema cannot be represented safely as a Gemini function parameter".into());
    }
    if let Some(all_of) = base.remove("allOf") {
        let branches = all_of.as_array().ok_or("allOf must be an array")?;
        let merged = merge_all_of(branches)?;
        base = merge_schema_objects(base, merged)?;
    }

    if let Some(one_of) = base.remove("oneOf") {
        if base.contains_key("anyOf") {
            return Err("schema combines oneOf and anyOf; refusing to weaken their intersection".into());
        }
        base.insert("anyOf".into(), one_of);
    }

    if let Some(types) = base.get("type").and_then(Value::as_array).cloned() {
        let non_null: Vec<Value> = types.into_iter().filter(|kind| kind.as_str() != Some("null")).collect();
        if non_null.is_empty() {
            return Err("null-only type union cannot be represented safely as a Gemini function parameter".into());
        }
        if non_null.len() == 1 {
            base.insert("type".into(), non_null[0].clone());
            if types_contains_null(&input["type"]) {
                base.insert("nullable".into(), json!(true));
            }
        } else {
            return Ok(json_union_schema(&base, "type union"));
        }
    }

    if let Some(any_of) = base.get("anyOf").or_else(|| base.get("oneOf")).and_then(Value::as_array) {
        if any_of.is_empty() {
            return Err("union schema has no branches".into());
        }
        let non_null: Vec<Value> = any_of.iter()
            .filter(|branch| branch.get("type").and_then(Value::as_str) != Some("null"))
            .cloned()
            .collect();
        if non_null.is_empty() {
            return Err("union schema contains only null; refusing to broaden its meaning".into());
        }
        if non_null.len() == 1 {
            let mut only = sanitize(&non_null[0])?;
            if any_of.len() != non_null.len() {
                only["nullable"] = json!(true);
            }
            return Ok(only);
        }
        return Ok(json_union_schema(&base, "anyOf/oneOf union"));
    }

    let kind = base.get("type").and_then(Value::as_str).unwrap_or("");
    let has_properties = base.get("properties").and_then(Value::as_object).is_some();
    if kind == "object" && !has_properties
        && base.get("additionalProperties") != Some(&Value::Bool(false))
    {
        let mut out = Map::new();
        out.insert("type".into(), json!("string"));
        let mut description = base.get("description").and_then(Value::as_str).unwrap_or("").to_string();
        if !description.is_empty() { description.push(' '); }
        description.push_str("Pass this free-form object as a JSON-encoded string. ");
        description.push_str(FREEFORM_MARKER);
        if let Some(extra) = base.get("additionalProperties") {
            description.push_str(&format!(" Additional property schema: {extra}."));
        }
        for (key, constraint) in &base {
            if !matches!(key.as_str(), "type" | "description" | "additionalProperties") {
                description.push_str(&format!(" {key} constraint: {constraint}."));
            }
        }
        out.insert("description".into(), json!(description));
        return Ok(Value::Object(out));
    }

    let mut out = Map::new();
    let mut notes = Vec::new();
    if kind == "object" && !has_properties {
        out.insert("properties".into(), json!({}));
    }
    for (key, value) in &base {
        match key.as_str() {
            "type" | "nullable" | "required" | "format" | "description" | "enum" => {
                out.insert(key.clone(), value.clone());
            }
            "properties" => {
                let props = value.as_object().ok_or("properties must be an object")?;
                let mut clean = Map::new();
                for (name, property) in props {
                    clean.insert(name.clone(), sanitize(property)?);
                }
                out.insert(key.clone(), Value::Object(clean));
            }
            "items" => {
                out.insert(key.clone(), sanitize(value)?);
            }
            "anyOf" => unreachable!("handled above"),
            "additionalProperties" => {
                notes.push(format!("Additional properties constraint: {value}"));
            }
            "$schema" | "$id" | "title" => {
                if key == "title" {
                    notes.push(format!("Title: {value}"));
                }
            }
            _ => notes.push(format!("{key}: {value}")),
        }
    }

    ensure_enum_type(&mut out);

    // Numeric and boolean enum values are stringified for Gemini, then
    // restored using the original schema before tool dispatch.
    normalize_enum_values(&mut out);

    if !notes.is_empty() {
        let old = out.get("description").and_then(Value::as_str).unwrap_or("");
        let note = format!("Schema notes (preserve these constraints): {}", notes.join("; "));
        let combined = if old.is_empty() { note } else { format!("{old} {note}") };
        out.insert("description".into(), json!(combined));
    }
    Ok(Value::Object(out))
}

fn types_contains_null(types: &Value) -> bool {
    types.as_array().is_some_and(|items| items.iter().any(|item| item.as_str() == Some("null")))
}

/// Gemini function schemas are stricter than general JSON Schema when a union
/// is nested beside other keywords. Encode the complete union as one JSON
/// string parameter, then restore it against the original MCP schema.
fn json_union_schema(schema: &Map<String, Value>, label: &str) -> Value {
    let description = schema.get("description").and_then(Value::as_str).unwrap_or("");
    json!({
        "type": "string",
        "description": format!(
            "{description} Provide this {label} value as a JSON-encoded string. {UNION_MARKER}"
        )
    })
}

fn ensure_enum_type(out: &mut Map<String, Value>) {
    if !out.contains_key("type") && out.contains_key("enum") {
        // Gemini requires a concrete type for enum-only parameter schemas.
        // Values are normalized to strings below and restored from the
        // original schema before the tool handler is called.
        out.insert("type".into(), json!("string"));
    }
}

fn normalize_enum_values(out: &mut Map<String, Value>) {
    if let Some(values) = out.get("enum").and_then(Value::as_array) {
        if values.iter().any(|value| !value.is_string()) {
            let converted: Vec<Value> = values.iter().map(|value| json!(enum_text(value))).collect();
            out.insert("enum".into(), Value::Array(converted));
        }
    }
}

fn enum_text(value: &Value) -> String {
    value.as_str().map(str::to_owned).unwrap_or_else(|| value.to_string())
}

fn merge_all_of(branches: &[Value]) -> Result<Map<String, Value>, String> {
    if branches.is_empty() {
        return Err("allOf has no branches".into());
    }
    let mut merged = Map::new();
    for branch in branches {
        let object = branch.as_object().ok_or("allOf contains a non-object schema; refusing lossy conversion")?;
        merged = merge_schema_objects(merged, object.clone())?;
    }
    Ok(merged)
}

fn merge_schema_objects(mut left: Map<String, Value>, right: Map<String, Value>) -> Result<Map<String, Value>, String> {
    for (key, value) in right {
        if key == "required" {
            if let Some(existing) = left.get_mut(&key) {
                let a = existing.as_array_mut().ok_or("allOf required must be an array")?;
                let b = value.as_array().ok_or("allOf required must be an array")?;
                for item in b {
                    if !a.contains(item) { a.push(item.clone()); }
                }
            } else {
                left.insert(key, value);
            }
            continue;
        }

        if key == "properties" {
            if let Some(existing) = left.get_mut(&key) {
                let a = existing.as_object_mut().ok_or("allOf properties must be an object")?;
                let b = value.as_object().ok_or("allOf properties must be an object")?;
                for (name, property) in b {
                    if let Some(previous) = a.get(name) {
                        if previous != property {
                            return Err(format!("allOf defines conflicting schemas for property '{name}'; refusing lossy conversion"));
                        }
                    } else {
                        a.insert(name.clone(), property.clone());
                    }
                }
            } else {
                left.insert(key, value);
            }
            continue;
        }

        if let Some(existing) = left.get(&key) {
            if existing != &value {
                return Err(format!("allOf has conflicting '{key}' constraints; refusing lossy conversion"));
            }
        } else {
            left.insert(key, value);
        }
    }
    Ok(left)
}

/// Restores Gemini arguments to the original MCP JSON value shape.
/// Stringified free-form objects are parsed strictly; malformed JSON is an error.
pub fn restore_value(value: &Value, original_schema: &Value) -> Result<Value, String> {
    let Some(schema) = original_schema.as_object() else { return Ok(value.clone()) };

    // Multi-branch unions are sent to Gemini as JSON-encoded strings.
    // Parse the model's JSON string before matching the original MCP branches.
    // The original MCP schema is the source of truth for restoring each value.
    // Detect the original union directly: the marker exists only in the
    // sanitized Gemini schema, while this function receives the MCP schema.
    let union_branches: Option<Vec<Value>> = if let Some(types) = schema.get("type").and_then(Value::as_array) {
        Some(types.iter().filter_map(|kind| {
            kind.as_str().map(|kind| {
                let mut branch = schema.clone();
                branch.insert("type".into(), json!(kind));
                Value::Object(branch)
            })
        }).collect())
    } else {
        schema.get("anyOf").or_else(|| schema.get("oneOf"))
            .and_then(Value::as_array).map(|branches| branches.to_vec())
    };
    if let Some(branches) = union_branches.filter(|branches| branches.len() > 1) {
        let Value::String(encoded) = value else {
            return Err("Gemini union argument must be a JSON-encoded string".into());
        };
        let parsed: Value = serde_json::from_str(encoded)
            .map_err(|e| format!("Gemini union argument is not valid JSON: {e}"))?;
        let matching: Vec<&Value> = branches.iter()
            .filter(|branch| matches_type(&parsed, branch))
            .collect();
        if schema.get("oneOf").is_some() && matching.len() != 1 {
            return Err("decoded oneOf argument must match exactly one original branch".into());
        }
        let mut outcomes = Vec::new();
        for branch in matching {
            if let Ok(candidate) = restore_value(&parsed, branch) {
                if !outcomes.contains(&candidate) {
                    outcomes.push(candidate);
                }
            }
        }
        return match outcomes.len() {
            1 => Ok(outcomes.remove(0)),
            0 => Err("decoded Gemini union argument does not match any original branch".into()),
            _ => Err("decoded Gemini union argument matches multiple original branches".into()),
        };
    }

    // JSON Schema type arrays with one non-null branch are not string-encoded.
    // JSON Schema type arrays are unions. Restore each compatible branch
    // from the original schema so an object encoded as a string is not confused
    // with a genuine string branch.
    if let Some(types) = schema.get("type").and_then(Value::as_array) {
        let mut outcomes = Vec::new();
        for kind in types {
            let Some(kind) = kind.as_str() else {
                return Err("type union contains a non-string member; refusing ambiguous restoration".into());
            };
            let mut branch = schema.clone();
            branch.insert("type".into(), json!(kind));
            if matches_type(value, &Value::Object(branch.clone())) {
                if let Ok(candidate) = restore_value(value, &Value::Object(branch)) {
                    if !outcomes.contains(&candidate) {
                        outcomes.push(candidate);
                    }
                }
            }
        }
        if outcomes.len() == 1 {
            return Ok(outcomes.remove(0));
        }
        if outcomes.len() > 1 {
            return Err("type-union argument matches multiple original branches; refusing to guess".into());
        }
        if outcomes.is_empty() {
            return Err("argument does not match any original type-union branch".into());
        }
    }

    if schema.get("type").and_then(Value::as_str) == Some("object")
        && schema.get("additionalProperties") != Some(&Value::Bool(false))
        && !schema.get("properties").and_then(Value::as_object).is_some()
    {
        return match value {
            Value::String(encoded) => {
                let parsed: Value = serde_json::from_str(encoded)
                    .map_err(|e| format!("free-form object argument is not valid JSON: {e}"))?;
                if parsed.is_object() {
                    Ok(parsed)
                } else {
                    Err("free-form object argument must encode a JSON object".into())
                }
            },
            Value::Object(_) => Ok(value.clone()),
            _ => Err("free-form object argument must be a JSON object or JSON-encoded string".into()),
        };
    }

    if let Some(items) = schema.get("items") {
        if let Value::Array(values) = value {
            let mut restored = Vec::with_capacity(values.len());
            for item in values { restored.push(restore_value(item, items)?); }
            return Ok(Value::Array(restored));
        }
    }

    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        if let Value::Object(values) = value {
            let mut restored = values.clone();
            for (name, property_schema) in properties {
                if let Some(item) = values.get(name) {
                    restored.insert(name.clone(), restore_value(item, property_schema)?);
                }
            }
            return Ok(Value::Object(restored));
        }
    }

    if let Some(branches) = schema.get("anyOf").or_else(|| schema.get("oneOf")).and_then(Value::as_array) {
        let matching: Vec<&Value> = branches.iter().filter(|branch| matches_type(value, branch)).collect();
        if schema.get("oneOf").is_some() && matching.len() > 1 {
            return Err("oneOf argument matches multiple branches; refusing to guess".into());
        }
        if matching.len() == 1 {
            return restore_value(value, matching[0]);
        }
        if matching.len() > 1 {
            let mut outcomes = Vec::new();
            for branch in matching {
                if let Ok(candidate) = restore_value(value, branch) {
                    if !outcomes.contains(&candidate) { outcomes.push(candidate); }
                }
            }
            if outcomes.len() == 1 { return Ok(outcomes.remove(0)); }
            if outcomes.len() > 1 { return Err("union argument matches multiple branches; refusing to guess its original type".into()); }
        }
    }

    if let (Some(enum_values), Value::String(text)) = (schema.get("enum").and_then(Value::as_array), value) {
        let matches: Vec<&Value> = enum_values.iter().filter(|candidate| enum_text(candidate) == *text).collect();
        if matches.len() == 1 && !matches[0].is_string() {
            return Ok(matches[0].clone());
        }
        if matches.len() > 1 {
            return Err("enum string maps to multiple original values; refusing ambiguous restoration".into());
        }
    }
    Ok(value.clone())
}

fn matches_type(value: &Value, schema: &Value) -> bool {
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => value.is_object() || (
            value.as_str().is_some()
                && schema.get("properties").and_then(Value::as_object).is_none()
                && schema.get("additionalProperties") != Some(&Value::Bool(false))
                && value.as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()).is_some_and(|v| v.is_object())
        ),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("integer") => value.as_i64().is_some() || value.as_u64().is_some(),
        Some("number") => value.is_number(),
        Some("boolean") => value.is_boolean(),
        Some("null") => value.is_null(),
        _ => true,
    }
}

pub fn strip_no_args_placeholder(args: &mut Value) {
    if let Value::Object(map) = args {
        map.remove(NO_ARGS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enum_only_numeric_schema_gets_a_gemini_type_and_restores_numbers() {
        let original = json!({"enum":[1,2]});
        let clean = sanitize_schema(&original).unwrap();
        assert_eq!(clean["type"], "string");
        assert_eq!(clean["enum"], json!(["1","2"]));
        assert_eq!(restore_value(&json!("2"), &original).unwrap(), json!(2));
    }

    #[test]
    fn explicit_null_any_of_branch_becomes_nullable() {
        let clean = sanitize_schema(&json!({"anyOf":[
            {"type":"string"},
            {"type":"null"}
        ]})).unwrap();
        assert_eq!(clean["type"], "string");
        assert_eq!(clean["nullable"], true);
        assert!(clean.get("anyOf").is_none());
    }

    #[test]
    fn null_only_schema_is_rejected_instead_of_broadened() {
        assert!(sanitize_schema(&json!({"type":"null"})).is_err());
        assert!(sanitize_schema(&json!({"type":["null"]})).is_err());
    }

    #[test]
    fn type_unions_use_gemini_safe_json_string_encoding() {
        let schema = json!({"type":["string","integer","null"]});
        let clean = sanitize_schema(&schema).unwrap();
        assert_eq!(clean["type"], "string");
        assert!(clean["description"].as_str().unwrap().contains(UNION_MARKER));
        let value = json!("42");
        assert_eq!(restore_value(&value, &schema).unwrap(), json!(42));
        let string_value = json!("\"hello\"");
        assert_eq!(restore_value(&string_value, &schema).unwrap(), json!("hello"));
        assert!(clean.get("anyOf").is_none());
    }

    #[test]
    fn any_of_union_is_encoded_without_unsupported_sibling_fields() {
        let schema = json!({"anyOf":[
            {"type":"object","properties":{"x":{"type":"integer"}}},
            {"type":"string"}
        ],"description":"Either object or string"});
        let clean = sanitize_schema(&schema).unwrap();
        assert_eq!(clean["type"], "string");
        assert_eq!(clean.as_object().unwrap().len(), 2);
        let value = json!("{\"x\":7}");
        assert_eq!(restore_value(&value, &schema).unwrap(), json!({"x":7}));
    }

    #[test]
    fn freeform_objects_round_trip_at_nested_and_array_paths() {
        let schema = json!({"type":"object","properties":{
            "metadata":{"type":"object","additionalProperties":true},
            "items":{"type":"array","items":{"type":"object"}}
        }});
        let clean = sanitize_schema(&schema).unwrap();
        assert_eq!(clean["properties"]["metadata"]["type"], "string");
        let args = json!({"metadata":"{\"hello\":1}","items":["{\"x\":true}"]});
        assert_eq!(restore_value(&args, &schema).unwrap(), json!({"metadata":{"hello":1},"items":[{"x":true}]}));
    }

    #[test]
    fn closed_empty_objects_are_not_misrepresented_as_freeform_strings() {
        let schema = json!({"type":"object","properties":{},"additionalProperties":false});
        let clean = sanitize_schema(&schema).unwrap();
        assert_eq!(clean["type"], "object");
        assert_eq!(clean["properties"], json!({}));
        assert_eq!(restore_value(&json!({}), &schema).unwrap(), json!({}));
    }

    #[test]
    fn encoded_freeform_object_union_restores_the_matching_branch() {
        let schema = json!({"anyOf":[
            {"type":"object"},
            {"type":"string"}
        ]});
        let value = json!("{\"name\":\"x\"}");
        assert_eq!(restore_value(&value, &schema).unwrap(), json!({"name":"x"}));
        let encoded_string = json!("\"hello\"");
        assert_eq!(restore_value(&encoded_string, &schema).unwrap(), json!("hello"));
    }
    #[test]
    fn one_of_rejects_values_matching_multiple_branches() {
        let schema = json!({"oneOf":[
            {"type":"number"},
            {"type":"integer"}
        ]});
        assert!(restore_value(&json!(5), &schema).is_err());
        assert!(restore_value(&json!("5"), &schema).is_err());
    }

    #[test]
    fn original_type_array_restores_stringified_freeform_objects() {
        let schema = json!({"type":["object","null"]});
        let value = json!("{\"k\":1}");
        assert_eq!(restore_value(&value, &schema).unwrap(), json!({"k":1}));
        assert_eq!(restore_value(&json!(null), &schema).unwrap(), json!(null));
    }

    #[test]
    fn original_type_array_rejects_string_or_object_ambiguity() {
        let schema = json!({"type":["object","string"]});
        assert!(restore_value(&json!("{\"k\":1}"), &schema).is_err());
    }

    #[test]
    fn no_ambiguous_union_coercion_is_performed() {
        let schema = json!({"anyOf":[{"type":"string"},{"type":"integer"}]});
        let value = json!("42");
        assert_eq!(restore_value(&value, &schema).unwrap(), json!("42"));
    }

    #[test]
    fn all_of_merges_disjoint_properties_and_rejects_conflicts() {
        let clean = sanitize_schema(&json!({"allOf":[
            {"type":"object","properties":{"a":{"type":"string"}},"required":["a"]},
            {"type":"object","properties":{"b":{"type":"integer"}},"required":["b"]}
        ]})).unwrap();
        assert_eq!(clean["properties"]["a"]["type"], "string");
        assert_eq!(clean["properties"]["b"]["type"], "integer");
        assert!(sanitize_schema(&json!({"allOf":[{"type":"string"},{"type":"integer"}]})).is_err());
    }

    #[test]
    fn numeric_enum_values_restore_to_original_json_types() {
        let schema = json!({"type":"integer","enum":[1,2]});
        let value = json!("2");
        assert_eq!(restore_value(&value, &schema).unwrap(), json!(2));
    }
}
