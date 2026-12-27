#![forbid(unsafe_code)]

//! Deterministic automatic name allocation (`FORMAT.md` section 6.5,
//! `docs/adr/0023-automatic-name-allocation.md`).

use std::collections::BTreeSet;

use crate::error::{Result, VaultError};
use crate::limits::MAX_NAME_BYTES;

/// Namespace kind for name allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    /// Folder names append the suffix at the end.
    Folder,
    /// Item names insert the suffix before the final extension when possible.
    Item,
}

/// Validate a folder/item name against the manifest rules.
pub fn validate_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return Err(VaultError::InvalidName);
    }
    if name == "." || name == ".." {
        return Err(VaultError::InvalidName);
    }
    for c in name.chars() {
        if c == '/' || c == '\\' || c.is_control() {
            return Err(VaultError::InvalidName);
        }
    }
    Ok(())
}

/// Allocate a name in a namespace described by an exact occupied set.
///
/// The wanted name is validated but never repaired; invalid names fail. If the
/// wanted name is free it is returned unchanged. Otherwise the deterministic
/// ` (2)`, ` (3)`, ... suffix is used with the folder (append) or item
/// (before-extension) rules.
pub fn allocate_name(kind: NameKind, wanted: &str, occupied: &BTreeSet<String>) -> Result<String> {
    allocate_name_with(kind, wanted, |candidate| occupied.contains(candidate))
}

/// Allocate a name using a caller-supplied occupancy predicate. This lets the
/// exporter model destination-filesystem collision rules (for example
/// case-insensitive or normalization-insensitive matching).
pub fn allocate_name_with<F>(kind: NameKind, wanted: &str, mut is_occupied: F) -> Result<String>
where
    F: FnMut(&str) -> bool,
{
    validate_name(wanted)?;
    if !is_occupied(wanted) {
        return Ok(wanted.to_string());
    }

    // Search is bounded by the number of occupied names plus a little slack.
    // A caller predicate that reports every possible string occupied would
    // otherwise loop forever, so use a generous fixed cap that also bounds
    // suffix growth well below the 255-byte name limit.
    const MAX_ATTEMPTS: u64 = 1_000_000;
    for n in 2..=u64::MAX {
        if n > MAX_ATTEMPTS {
            break;
        }
        let candidate = build_candidate(kind, wanted, n);
        if validate_name(&candidate).is_err() {
            // An invalid candidate cannot be selected; keep searching in case
            // a shorter suffix (already tried) was the only valid shape.
            continue;
        }
        if !is_occupied(&candidate) {
            return Ok(candidate);
        }
    }
    Err(VaultError::LimitExceeded)
}

fn build_candidate(kind: NameKind, wanted: &str, n: u64) -> String {
    let suffix = format!(" ({n})");
    match kind {
        NameKind::Folder => append_with_suffix(wanted, &suffix),
        NameKind::Item => {
            if let Some(dot) = extension_separator(wanted) {
                let stem = &wanted[..dot];
                let extension = &wanted[dot..];
                let fixed = suffix.len().saturating_add(extension.len());
                if fixed <= MAX_NAME_BYTES {
                    let budget = MAX_NAME_BYTES - fixed;
                    let stem_prefix = longest_prefix_within(stem, budget);
                    let mut candidate = String::with_capacity(stem_prefix.len() + fixed);
                    candidate.push_str(stem_prefix);
                    candidate.push_str(&suffix);
                    candidate.push_str(extension);
                    return candidate;
                }
            }
            append_with_suffix(wanted, &suffix)
        }
    }
}

/// Append the suffix to the longest whole-scalar prefix keeping <= 255 bytes.
fn append_with_suffix(wanted: &str, suffix: &str) -> String {
    if suffix.len() >= MAX_NAME_BYTES {
        // Keep the suffix itself untruncated; no valid append is possible.
        return suffix.to_string();
    }
    let budget = MAX_NAME_BYTES - suffix.len();
    let prefix = longest_prefix_within(wanted, budget);
    let mut out = String::with_capacity(prefix.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(suffix);
    out
}

/// Longest prefix of `s` whose UTF-8 length is <= `max_bytes`, ending on a
/// Unicode scalar-value boundary.
fn longest_prefix_within(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

/// Byte index of the last `.` that is neither the first nor the final code
/// point of the name.
fn extension_separator(name: &str) -> Option<usize> {
    let bytes = name.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    // A trailing dot is the final code point; a leading dot is the first.
    (1..bytes.len() - 1).rev().find(|&idx| bytes[idx] == b'.')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn free_name_is_unchanged() {
        let mut occupied = set(&["other.jpg"]);
        let got = allocate_name(NameKind::Item, "photo.jpg", &occupied).unwrap();
        assert_eq!(got, "photo.jpg");
        occupied.insert(got);
        assert!(occupied.contains("photo.jpg"));
    }

    #[test]
    fn folder_and_item_collision_examples() {
        let occupied = set(&["photo.jpg"]);
        assert_eq!(
            allocate_name(NameKind::Folder, "photo.jpg", &occupied).unwrap(),
            "photo.jpg (2)"
        );
        assert_eq!(
            allocate_name(NameKind::Item, "photo.jpg", &occupied).unwrap(),
            "photo (2).jpg"
        );

        let occupied = set(&[
            "photo.jpg",
            "photo.jpg (2)",
            "photo (2).jpg",
            "photo (3).jpg",
        ]);
        assert_eq!(
            allocate_name(NameKind::Folder, "photo.jpg", &occupied).unwrap(),
            "photo.jpg (3)"
        );
        assert_eq!(
            allocate_name(NameKind::Item, "photo.jpg", &occupied).unwrap(),
            "photo (4).jpg"
        );
    }

    #[test]
    fn extensions_and_dots() {
        let occupied = set(&["photo.tar.gz"]);
        assert_eq!(
            allocate_name(NameKind::Item, "photo.tar.gz", &occupied).unwrap(),
            "photo.tar (2).gz"
        );
        let occupied = set(&[".hidden"]);
        assert_eq!(
            allocate_name(NameKind::Item, ".hidden", &occupied).unwrap(),
            ".hidden (2)"
        );
        let occupied = set(&["photo."]);
        assert_eq!(
            allocate_name(NameKind::Item, "photo.", &occupied).unwrap(),
            "photo. (2)"
        );
    }

    #[test]
    fn invalid_names_are_never_repaired() {
        let occupied = set(&[]);
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb", "a\u{7f}b"] {
            assert_eq!(
                allocate_name(NameKind::Item, bad, &occupied),
                Err(VaultError::InvalidName),
                "bad name {bad:?}"
            );
            assert_eq!(
                allocate_name(NameKind::Folder, bad, &occupied),
                Err(VaultError::InvalidName)
            );
        }
        let too_long = "a".repeat(256);
        assert_eq!(
            allocate_name(NameKind::Folder, &too_long, &occupied),
            Err(VaultError::InvalidName)
        );
    }

    #[test]
    fn ascii_255_byte_truncation() {
        let wanted = "a".repeat(255);
        let occupied = set(&[&wanted]);
        let got = allocate_name(NameKind::Folder, &wanted, &occupied).unwrap();
        assert_eq!(got.len(), 255);
        assert!(got.ends_with(" (2)"));
        assert_eq!(got, format!("{} (2)", "a".repeat(251)));

        let got = allocate_name(NameKind::Item, &wanted, &occupied).unwrap();
        assert_eq!(got.len(), 255);
        assert_eq!(got, format!("{} (2)", "a".repeat(251)));
    }

    #[test]
    fn multibyte_truncation_uses_scalar_boundaries() {
        let wanted = "é".repeat(127); // 254 bytes, no extension
        let occupied = set(&[&wanted]);
        let got = allocate_name(NameKind::Folder, &wanted, &occupied).unwrap();
        assert!(got.is_char_boundary(got.len()));
        assert!(got.len() <= 255);
        assert!(got.ends_with(" (2)"));
        // 255 - 4 = 251 bytes budget; 125 * 2 = 250 bytes fit.
        assert_eq!(got, format!("{} (2)", "é".repeat(125)));
    }

    #[test]
    fn extension_overflow_falls_back_to_append() {
        // Extension is 252 bytes: suffix (4) + extension (252) > 255.
        let wanted = format!("a.{}", "b".repeat(251));
        assert_eq!(wanted.len(), 253);
        let occupied = set(&[&wanted]);
        let got = allocate_name(NameKind::Item, &wanted, &occupied).unwrap();
        assert_eq!(got.len(), 255); // full wanted + " (2)" = 257 > 255, so truncated
        assert!(got.len() <= 255);
        assert!(got.ends_with(" (2)"));
        let expected = format!("{} (2)", &wanted[..251]);
        assert_eq!(got, expected);
    }

    #[test]
    fn repeated_collisions_and_caller_order() {
        let mut occupied = set(&[]);
        let mut results = Vec::new();
        for _ in 0..5 {
            let got = allocate_name(NameKind::Folder, "x", &occupied).unwrap();
            occupied.insert(got.clone());
            results.push(got);
        }
        assert_eq!(results, ["x", "x (2)", "x (3)", "x (4)", "x (5)"]);
    }

    #[test]
    fn exact_code_points_no_case_fold_or_normalization() {
        let occupied = set(&["Photo.JPG"]);
        assert_eq!(
            allocate_name(NameKind::Item, "photo.jpg", &occupied).unwrap(),
            "photo.jpg"
        );
        let occupied = set(&["caf\u{00e9}"]);
        assert_eq!(
            allocate_name(NameKind::Folder, "cafe\u{0301}", &occupied).unwrap(),
            "cafe\u{0301}"
        );
        // Case-insensitive predicate models a case-insensitive destination.
        let mut emitted = set(&["Photo.JPG"]);
        let got = allocate_name_with(NameKind::Item, "photo.jpg", |candidate| {
            emitted
                .iter()
                .any(|e| e.to_lowercase() == candidate.to_lowercase())
        })
        .unwrap();
        assert_eq!(got, "photo (2).jpg");
        emitted.insert(got);
    }
}
