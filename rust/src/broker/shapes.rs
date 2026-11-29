//! HIP-1471 §6's one list of credential shapes (`secret-shapes.json`, embedded verbatim from
//! hanzoai/hips): a string matching any pattern is a raw secret where none belongs (WB006).
//! The patterns use lookaround, which the `regex` crate does not read; `fancy-regex` reads them
//! as written, and [`tests`] reproduces every vector in the file.

use serde::Deserialize;
use std::sync::OnceLock;

const SHAPES: &str = include_str!("secret-shapes.json");

#[derive(Deserialize)]
struct File {
    patterns: Vec<Pattern>,
}

#[derive(Deserialize)]
struct Pattern {
    name: String,
    pattern: String,
}

fn compiled() -> &'static [(String, fancy_regex::Regex)] {
    static ONCE: OnceLock<Vec<(String, fancy_regex::Regex)>> = OnceLock::new();
    ONCE.get_or_init(|| {
        let f: File = serde_json::from_str(SHAPES).expect("secret-shapes.json is HIP-1471's and must parse");
        f.patterns
            .into_iter()
            .map(|p| {
                let re = fancy_regex::Regex::new(&p.pattern).unwrap_or_else(|e| panic!("secret shape {}: {e}", p.name));
                (p.name, re)
            })
            .collect()
    })
}

/// The name of the first credential shape `text` matches, if any.
pub fn credential(text: &str) -> Option<&'static str> {
    // A match error is a pattern exceeding its backtrack limit on this input: treat it as a
    // match, so a string nobody could judge is refused rather than let through.
    compiled().iter().find(|(_, re)| re.is_match(text).unwrap_or(true)).map(|(n, _)| n.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn every_hip_1471_secret_shape_vector_is_reproduced() {
        let file: Value = serde_json::from_str(SHAPES).unwrap();
        let vectors = file["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 21);
        for v in vectors {
            let text = v["text"].as_str().unwrap();
            let want = v["match"].as_bool().unwrap();
            assert_eq!(credential(text).is_some(), want, "{text:?}: expected match={want}, got {:?}", credential(text));
        }
    }
}
