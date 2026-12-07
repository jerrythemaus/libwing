//! Consistency checks for the embedded property map (U1: R8, R9, R30, R31).
//!
//! `src/propmap.bin` and `src/propmap.jsonl` are regenerated from the full,
//! per-model sweep at `propmap.jsonl` plus the custom-firmware rows in
//! `extensions/` via:
//!
//!     cargo run --example wingschema -- embed
//!
//! These tests guard against the embedded map silently drifting from that
//! source sweep again (which is exactly what happened before: the embedded
//! map was built from a default-model-only sweep and was missing per-model
//! subtrees like `/fx/1/HALL/...`).
//!
//! The whole point of this file is the embedded map, so it's gated on the
//! `propmap` feature: under `--no-default-features` `NAME_TO_DEF` is empty by
//! design and these consistency checks don't apply.
#![cfg(feature = "propmap")]

use libwing::WingConsole;
use std::collections::HashSet;
use std::path::PathBuf;

/// Every row the embedded map is built from: the full, per-model sweep, then the
/// custom-firmware rows (`wingschema`'s `EMBED_SOURCES`). Excluded from the packaged
/// crate (see Cargo.toml), but present in the repo checkout these tests run from.
fn sweep_text() -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    ["propmap.jsonl", "extensions/wing-firmware.jsonl"]
        .iter()
        .map(|p| std::fs::read_to_string(root.join(p)).expect("embed source present"))
        .collect()
}

/// Every `fullname` in the sources, in file order (duplicates preserved,
/// so callers can tell a genuine duplicate row apart from a merely-large file).
fn sweep_fullnames() -> Vec<String> {
    let text = sweep_text();
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let row = jzon::parse(line).expect("valid JSON line in propmap.jsonl");
            row["fullname"]
                .as_str()
                .expect("sweep row has a fullname")
                .to_string()
        })
        .collect()
}

#[test]
fn embedded_row_count_matches_sweep() {
    let fullnames = sweep_fullnames();
    let unique: HashSet<&str> = fullnames.iter().map(String::as_str).collect();

    // The sweep itself must have no duplicate fullnames: NAME_TO_DEF is keyed by
    // fullname, so a duplicate would silently drop one of the two rows.
    assert_eq!(
        fullnames.len(),
        unique.len(),
        "propmap.jsonl has {} duplicate fullname rows",
        fullnames.len() - unique.len()
    );

    assert_eq!(
        WingConsole::propmap_len(),
        fullnames.len(),
        "embedded NAME_TO_DEF entry count must equal the full sweep row count \
         (no undocumented exclusions)"
    );
}

#[test]
fn every_sweep_path_is_unique_and_resolvable() {
    for fullname in sweep_fullnames() {
        assert!(
            WingConsole::name_to_def(&fullname).is_some(),
            "sweep fullname `{fullname}` did not make it into the embedded map"
        );
    }
}

#[test]
fn id_collision_enumerates_all_model_variants() {
    // /fx/1/EXT and /fx/1/HALL are different reverb/effect models on the same
    // fx slot; the Wing protocol reuses parameter ids across mutually
    // exclusive per-model subtrees, so this id must resolve to both.
    const SHARED_ID: i32 = 638586229;

    let defs = WingConsole::id_to_defs(SHARED_ID).expect("id has known variants");
    let names: HashSet<&str> = defs.iter().map(|(n, _)| n.as_str()).collect();

    assert!(
        names.contains("/fx/1/EXT/egrp"),
        "expected /fx/1/EXT/egrp among variants, got {names:?}"
    );
    assert!(
        names.contains("/fx/1/HALL/pdel"),
        "expected /fx/1/HALL/pdel among variants, got {names:?}"
    );
}

#[test]
fn custom_firmware_rows_are_embedded_with_stock_hash_ids() {
    // Ids are the stock node hash of the path, as the firmware's tree generator gives them.
    let xf = WingConsole::name_to_def("/xf").expect("/xf from extensions/wing-firmware.jsonl");
    assert_eq!(xf.id, 904970713);
    assert_eq!(WingConsole::name_to_id("/xf/syseq4/on"), Some(-1870259368));
    let on = WingConsole::name_to_def("/xf/syseq4/on").unwrap();
    assert_eq!(on.parent_id, WingConsole::name_to_id("/xf/syseq4").unwrap());
}

#[test]
fn extension_rows_are_exactly_the_custom_firmware_subtrees() {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("extensions/wing-firmware.jsonl"),
    )
    .unwrap();
    let extension: HashSet<String> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            jzon::parse(l).unwrap()["fullname"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    let custom: HashSet<String> = WingConsole::propmap_iter()
        .filter(|(name, _)| WingConsole::is_custom_firmware_path(name))
        .map(|(name, _)| name.to_owned())
        .collect();
    assert_eq!(custom, extension);
    assert_eq!(
        WingConsole::stock_propmap_iter().count() + extension.len(),
        WingConsole::propmap_len()
    );
    assert!(!WingConsole::is_custom_firmware_path("/xfoo"));
}

#[test]
fn dynamic_per_model_subtrees_are_present() {
    // These only exist because the embedded map now carries per-model
    // subtrees; the old default-model-only map had none of them.
    assert!(
        WingConsole::name_to_def("/fx/1/HALL/pdel").is_some(),
        "missing /fx/1/HALL/pdel (fx reverb model subtree)"
    );
    assert!(
        WingConsole::name_to_def("/ch/1/eq/STD/lg").is_some(),
        "missing /ch/1/eq/STD/lg (channel EQ model subtree)"
    );
    assert!(
        WingConsole::name_to_def("/ch/1/gate/GATE/thr").is_some(),
        "missing /ch/1/gate/GATE/thr (channel gate/dyn model subtree)"
    );
}

/// jzon compares numbers by their decimal digits, and rows written by another JSON encoder
/// (the custom-firmware rows) spell the same f32 differently. The range floats are
/// therefore compared by value: both sides re-encoded from the f32 the def stores.
fn normalize_floats(row: &mut jzon::JsonValue) {
    for key in ["minfloat", "maxfloat"] {
        if let Some(v) = row[key].as_f64() {
            row.insert(key, f64::from(v as f32)).unwrap();
        }
    }
}

#[test]
fn embedded_defs_round_trip_every_sweep_row_field_for_field() {
    // The offline embed path *reconstructs* each def's wire bytes from the sweep
    // JSON (it has no captured raw bytes), so this guards the reconstruction:
    // re-serializing every embedded def through the same `to_json()` that produced
    // the sweep rows must reproduce each row exactly — any dropped or mangled
    // field (type, unit, range, steps, enum items, read_only, index) shows up as
    // an inequality here.
    let text = sweep_text();
    for (lineno, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut row = jzon::parse(line).expect("valid JSON row");
        // Historical sweep rows omitted zero-count enum metadata. The codec now
        // represents that valid wire count explicitly as an empty collection.
        if matches!(row["type"].as_str(), Some("string enum" | "float enum"))
            && !row.has_key("items")
        {
            row.insert("items", jzon::JsonValue::new_array()).unwrap();
        }
        normalize_floats(&mut row);
        let fullname = row["fullname"].as_str().expect("row has fullname");
        let def = WingConsole::name_to_def(fullname)
            .unwrap_or_else(|| panic!("`{fullname}` missing from embedded map"));
        let mut json = def.to_json();
        json.insert("fullname", fullname).unwrap();
        normalize_floats(&mut json);
        assert_eq!(
            json,
            row,
            "embedded def for `{fullname}` (line {}) does not round-trip its sweep row",
            lineno + 1
        );
    }
}
