"""Tests for CICIoT2023 cleaning, dedupe and the build_dataset CLI."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detection.clean import (
    ATTACK_TYPE_COLUMN,
    PROFILES,
    SPLIT_COLUMN,
    SPLIT_NAMES,
    UNKNOWN_CATEGORY,
    CleanReport,
    assign_split,
    cap_per_group,
    constant_columns,
    dedupe_frame,
    feature_rename_map,
    normalize_frame,
    pick_label_column,
)
from detection.schema import (
    BINARY_COLUMN,
    CATEGORY_COLUMN,
    FEATURE_COLUMNS,
)
from scripts import build_dataset


def official_frame(n=3):
    """Minimal official-style frame: canonical spelling, text label."""
    return pd.DataFrame({
        "flow_duration": [1.0, 2.0, 3.0][:n],
        "Header_Length": [54.0, 80.0, 6.0][:n],
        "Rate": [10.0, 5000.0, 200.0][:n],
        "Srate": [5.0, 2500.0, 100.0][:n],
        "IAT": [1e8, 2e8, 3e8][:n],
        "label": ["BenignTraffic", "DDoS-SYN_Flood", "Recon-PingSweep"][:n],
    })


def hf_frame():
    """HuggingFace mirror shape: text 'Label' + derived binary 'label'."""
    return pd.DataFrame({
        "Header_Length": [54, 80],
        "Protocol Type": [6, 17],
        "Rate": [10.0, 5000.0],
        "Label": ["BenignTraffic", "DDoS-SYN_Flood"],
        "label": [0, 1],
    })


# --- label column selection -------------------------------------------------


def test_pick_label_column_prefers_text_over_binary():
    df = hf_frame()
    assert pick_label_column(df) == "Label"


def test_hf_layout_collision_is_resolved():
    """The 0/1 'label' must not win over the text 'Label'."""
    out, report = normalize_frame(hf_frame())
    assert report.label_column == "Label"
    assert out[CATEGORY_COLUMN].tolist() == ["BenignTraffic", "DDoS"]
    assert out[BINARY_COLUMN].tolist() == [0, 1]


def test_hf_layout_reports_missing_features_instead_of_silently_dropping():
    _, report = normalize_frame(hf_frame())
    assert "Srate" in report.features_missing
    assert "flow_duration" in report.features_missing
    assert len(report.features_present) + len(report.features_missing) == len(
        FEATURE_COLUMNS
    )


def test_hf_layout_fails_strict_schema():
    with pytest.raises(ValueError, match="missing canonical features"):
        normalize_frame(hf_frame(), strict_schema=True)


def test_binary_only_label_gives_actionable_error():
    df = hf_frame().drop(columns=["Label"]).rename(columns={"label": "label"})
    df["label"] = [0, 1]
    with pytest.raises(ValueError, match="binary 0/1 label"):
        normalize_frame(df)


def test_missing_label_column_raises():
    with pytest.raises(ValueError, match="no label column"):
        normalize_frame(pd.DataFrame({"Rate": [1.0]}))


# --- feature normalization --------------------------------------------------


def test_feature_rename_map_records_dropped_columns():
    df = official_frame()
    df["Label"] = df["label"]
    report = CleanReport(label_column="label")
    mapping = feature_rename_map(df, report)
    assert set(mapping.values()) <= set(FEATURE_COLUMNS)
    assert "Label" in report.dropped_columns


def test_inf_and_unparseable_values_are_dropped_and_counted():
    df = official_frame()
    df["Rate"] = df["Rate"].astype(object)
    df.loc[0, "Rate"] = np.inf
    df.loc[1, "Rate"] = "oops"
    out, report = normalize_frame(df)
    assert len(out) == 1
    assert report.dropped_missing == 2


def test_unknown_label_is_counted_and_dropped():
    df = official_frame()
    df.loc[2, "label"] = "TotallyNewAttack"
    out, report = normalize_frame(df)
    assert report.unknown_labels == {"TotallyNewAttack": 1}
    assert report.dropped_unknown_label == 1
    assert "TotallyNewAttack" not in set(out[ATTACK_TYPE_COLUMN])


def test_unknown_label_can_be_kept():
    df = official_frame()
    df.loc[2, "label"] = "TotallyNewAttack"
    out, report = normalize_frame(df, drop_unknown_labels=False)
    assert UNKNOWN_CATEGORY in set(out[CATEGORY_COLUMN])
    assert report.dropped_unknown_label == 0


def test_attack_type_is_preserved_for_error_analysis():
    out, _ = normalize_frame(official_frame())
    assert set(out[ATTACK_TYPE_COLUMN]) == {
        "BenignTraffic",
        "DDoS-SYN_Flood",
        "Recon-PingSweep",
    }


# --- duplicate handling -----------------------------------------------------


def test_exact_duplicate_rows_are_dropped():
    df = official_frame()
    doubled = pd.concat([df, df], ignore_index=True)
    out, report = normalize_frame(doubled)
    result = dedupe_frame(out, report.features_present)
    assert len(result.frame) == 3
    assert result.dropped == 3


def test_identical_flow_with_two_labels_is_kept_and_flagged():
    """A benign twin must not delete an identical attack row."""
    df = official_frame(2)
    df.loc[1, ["flow_duration", "Header_Length", "Rate", "Srate", "IAT"]] = df.loc[0, [
        "flow_duration", "Header_Length", "Rate", "Srate", "IAT",
    ]]
    out, report = normalize_frame(df)
    result = dedupe_frame(out, report.features_present)
    assert result.dropped == 0
    assert set(result.frame[CATEGORY_COLUMN]) == {"BenignTraffic", "DDoS"}
    assert result.ambiguous == 1


def test_dedupe_spans_chunks():
    df = official_frame()
    out, report = normalize_frame(df)
    first = dedupe_frame(out, report.features_present)
    second = dedupe_frame(out, report.features_present,
                          seen_rows=first.seen_rows, seen_pairs=first.seen_pairs)
    assert len(second.frame) == 0
    assert second.dropped == 3


def test_cross_chunk_ambiguity_is_counted():
    df = official_frame(1)
    out, report = normalize_frame(df)
    first = dedupe_frame(out, report.features_present)
    twin = out.copy()
    twin[ATTACK_TYPE_COLUMN] = "DDoS-SYN_Flood"
    twin[CATEGORY_COLUMN] = "DDoS"
    second = dedupe_frame(twin, report.features_present,
                          seen_rows=first.seen_rows, seen_pairs=first.seen_pairs)
    assert len(second.frame) == 1
    assert second.ambiguous == 1


# --- balancing helpers ------------------------------------------------------


def test_cap_per_group_limits_each_raw_type_not_each_class():
    df = pd.DataFrame({
        ATTACK_TYPE_COLUMN: ["DDoS-SYN_Flood"] * 10 + ["DDoS-UDP_Flood"] * 10,
        CATEGORY_COLUMN: ["DDoS"] * 20,
    })
    capped, dropped = cap_per_group(df, max_rows=4, seed=1)
    assert dropped == 12
    assert capped[ATTACK_TYPE_COLUMN].value_counts().to_dict() == {
        "DDoS-SYN_Flood": 4,
        "DDoS-UDP_Flood": 4,
    }


def test_cap_noop_when_zero():
    df = pd.DataFrame({ATTACK_TYPE_COLUMN: ["a", "a"], CATEGORY_COLUMN: ["DoS", "DoS"]})
    capped, dropped = cap_per_group(df, max_rows=0)
    assert len(capped) == 2
    assert dropped == 0


def _tabular_frame():
    """Benign plus two attack types, with very different counts."""
    return pd.DataFrame({
        ATTACK_TYPE_COLUMN: ["BenignTraffic"] * 10
        + ["DDoS-SYN_Flood"] * 10
        + ["DoS-TCP_Flood"] * 4,
        CATEGORY_COLUMN: ["BenignTraffic"] * 10 + ["DDoS"] * 10 + ["DoS"] * 4,
    })


def test_benign_is_capped_by_its_own_budget():
    """Benign needs more rows than any single attack type."""
    capped, dropped = cap_per_group(
        _tabular_frame(), max_rows=2, benign_rows=5, seed=1
    )
    assert capped[ATTACK_TYPE_COLUMN].value_counts().to_dict() == {
        "BenignTraffic": 5,
        "DDoS-SYN_Flood": 2,
        "DoS-TCP_Flood": 2,
    }
    assert dropped == 15


def test_benign_budget_falls_back_to_per_type_budget():
    capped, _ = cap_per_group(_tabular_frame(), max_rows=3, benign_rows=0, seed=1)
    assert capped[ATTACK_TYPE_COLUMN].value_counts().to_dict() == {
        "BenignTraffic": 3,
        "DDoS-SYN_Flood": 3,
        "DoS-TCP_Flood": 3,
    }


def test_profiles_are_ordered_smoke_bench_full():
    assert PROFILES["smoke"]["max_per_class"] < PROFILES["bench"]["max_per_class"]
    assert PROFILES["smoke"]["max_benign"] < PROFILES["bench"]["max_benign"]
    assert PROFILES["full"] == {"max_per_class": 0, "max_benign": 0}
    assert PROFILES["bench"]["max_benign"] > PROFILES["bench"]["max_per_class"]


# --- stratified split -------------------------------------------------------


def test_assign_split_is_stratified_and_complete():
    df = pd.DataFrame({
        ATTACK_TYPE_COLUMN: ["A"] * 100 + ["B"] * 20,
        CATEGORY_COLUMN: ["DDoS"] * 100 + ["DoS"] * 20,
    })
    out = assign_split(df, val_frac=0.1, test_frac=0.2, seed=7)
    assert len(out) == 120
    assert set(out[SPLIT_COLUMN]) <= set(SPLIT_NAMES)
    counts = out.groupby([ATTACK_TYPE_COLUMN, SPLIT_COLUMN], observed=True).size()
    assert counts[("A", "test")] == 20
    assert counts[("A", "val")] == 10
    assert counts[("B", "test")] == 4
    assert counts[("B", "val")] == 2


def test_assign_split_is_deterministic_in_seed():
    df = pd.DataFrame({ATTACK_TYPE_COLUMN: ["A"] * 50, CATEGORY_COLUMN: ["DDoS"] * 50})
    a = assign_split(df, seed=1)[SPLIT_COLUMN].tolist()
    b = assign_split(df, seed=1)[SPLIT_COLUMN].tolist()
    c = assign_split(df, seed=2)[SPLIT_COLUMN].tolist()
    assert a == b
    assert a != c


def test_assign_split_keeps_tiny_groups_in_train():
    df = pd.DataFrame({
        ATTACK_TYPE_COLUMN: ["rare", "rare"],
        CATEGORY_COLUMN: ["BruteForce", "BruteForce"],
    })
    out = assign_split(df, seed=1)
    assert out[SPLIT_COLUMN].tolist() == ["train", "train"]


def test_assign_split_leaves_no_group_only_in_test():
    """Every attack type must be visible to the trainer as well."""
    df = pd.DataFrame({
        ATTACK_TYPE_COLUMN: ["A"] * 5 + ["B"] * 5,
        CATEGORY_COLUMN: ["DDoS"] * 5 + ["DoS"] * 5,
    })
    out = assign_split(df, seed=3)
    for name in ("A", "B"):
        assert "train" in set(out.loc[out[ATTACK_TYPE_COLUMN] == name, SPLIT_COLUMN])


def test_constant_columns_detected():
    df = pd.DataFrame({"a": [1, 1, 1], "b": [1, 2, 3]})
    assert constant_columns(df, ["a", "b"]) == ["a"]


# --- end-to-end CLI ---------------------------------------------------------


def test_build_writes_card_and_cleans(tmp_path):
    src = tmp_path / "raw"
    src.mkdir()
    official_frame().to_csv(src / "a.csv", index=False)
    # Duplicate file: same flows, must be de-duplicated across files.
    official_frame().to_csv(src / "b.csv", index=False)

    df, report, card = build_dataset.build(src, chunk_size=2)
    assert len(df) == 3
    assert report.dropped_duplicates == 3
    assert report.rows_in == 6
    assert card["columns"]["canonical_feature_count"] == len(FEATURE_COLUMNS)
    assert card["cleaning"]["rows"]["out"] == 3


def test_cli_main_writes_gzip_fallback_when_parquet_unavailable(tmp_path, capsys):
    src = tmp_path / "raw"
    src.mkdir()
    flood = pd.DataFrame([
        {
            "flow_duration": float(i + 1),
            "Header_Length": 80.0,
            "Rate": 1000.0 + i,
            "Srate": 500.0 + i,
            "IAT": 1e8 + i,
            "label": "DDoS-SYN_Flood",
        }
        for i in range(4)
    ])
    pd.concat([official_frame(1), flood], ignore_index=True).to_csv(
        src / "a.csv", index=False
    )
    out = tmp_path / "out" / "clean.parquet"
    code = build_dataset.main([
        "--src", str(src), "--out", str(out), "--max-per-class", "2",
    ])
    assert code == 0
    written = out if out.exists() else out.with_suffix(".csv.gz")
    assert written.exists()
    card_path = written.parent / f"{written.name.split('.')[0]}.card.json"
    payload = json.loads(card_path.read_text(encoding="utf-8"))
    assert payload["cleaning"]["rows"]["in"] == 5
    assert payload["cleaning"]["rows"]["out"] == 3
    assert payload["cleaning"]["rows"]["dropped_by_cap"] == 2
    assert payload["budget"]["max_per_class"] == 2
    assert "class distribution" in capsys.readouterr().out


def test_cli_reports_missing_source(tmp_path, capsys):
    code = build_dataset.main(["--src", str(tmp_path / "nope")])
    assert code == 1
    assert "error:" in capsys.readouterr().err


def test_cli_profile_budget_and_split_are_recorded(tmp_path):
    src = tmp_path / "raw"
    src.mkdir()
    flood = pd.DataFrame([
        {
            "flow_duration": float(i + 1),
            "Header_Length": 80.0,
            "Rate": 1000.0 + i,
            "Srate": 500.0 + i,
            "IAT": 1e8 + i,
            "label": "DDoS-SYN_Flood",
        }
        for i in range(30)
    ])
    pd.concat([official_frame(1), flood], ignore_index=True).to_csv(
        src / "a.csv", index=False
    )
    out = tmp_path / "clean.csv.gz"
    code = build_dataset.main([
        "--src", str(src), "--out", str(out), "--profile", "smoke",
    ])
    assert code == 0
    card = json.loads((tmp_path / "clean.card.json").read_text(encoding="utf-8"))
    assert card["profile"] == "smoke"
    assert card["budget"] == {
        "max_per_class": PROFILES["smoke"]["max_per_class"],
        "max_benign": PROFILES["smoke"]["max_benign"],
        "cap_applied": True,
    }
    assert card["split"]["stratified_by"] == ATTACK_TYPE_COLUMN
    assert sum(card["split"]["rows"].values()) == card["cleaning"]["rows"]["out"]
    df = pd.read_csv(out)
    assert SPLIT_COLUMN in df.columns


def test_build_rejects_empty_result(tmp_path):
    src = tmp_path / "raw"
    src.mkdir()
    df = official_frame()
    df["label"] = "UnknownAttackKind"
    df.to_csv(src / "a.csv", index=False)
    with pytest.raises(ValueError, match="No rows survived"):
        build_dataset.build(src)
