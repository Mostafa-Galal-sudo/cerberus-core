"""CICIoT2023 cleaning and schema validation.

The official UNB release and the public HuggingFace mirror disagree in three
ways that matter for reproducibility:

* **Columns** — the official CSVs ship 48 features; the mirror ships 39 and
  adds ``IGMP``. Loading the mirror against the canonical schema silently
  drops 10 features (including ``Srate``) unless the mismatch is reported.
* **Labels** — the mirror ships a fine-grained string ``Label`` *next to* a
  derived binary ``label``. Normalizing both names makes them collide, so a
  naive loader reads the 0/1 column and raises ``Unknown label: '1'``.
* **Units** — ``IAT`` is ~1e8 on the official release and ~1e-4 on the
  mirror. Thresholds calibrated on one are wrong on the other.

This module makes every one of those differences explicit: each dropped row,
column and label is counted and returned in a :class:`CleanReport` instead of
disappearing silently. It is deliberately dependency-light (pandas + numpy) so
the streaming CLI in ``scripts/build_dataset.py`` stays thin.

Design note on duplicates: rows are de-duplicated on *(features, label)*, not
on features alone. CICIoT2023 contains flow vectors that appear under more
than one label; collapsing by features would let a benign row shadow an
identical attack row and quietly delete attack signal from an already
2.4 %-minority class. Ambiguous vectors are counted instead of dropped.
"""
from __future__ import annotations

import zlib
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from pandas.api.types import is_numeric_dtype

from detection.schema import (
    BENIGN_LABEL,
    BINARY_COLUMN,
    CATEGORY_COLUMN,
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    binary_target,
    label_to_category,
    normalize_column,
)

#: Fine-grained raw label (``"DDoS-SYN_Flood"``). Kept so per-type balancing
#: and error analysis stay possible after the 33 -> 8 collapse.
ATTACK_TYPE_COLUMN = "attack_type"

#: Assignment of a row to ``train`` / ``val`` / ``test``, computed after
#: capping so the split is stratified and reproducible.
SPLIT_COLUMN = "split"

SPLIT_NAMES = ("train", "val", "test")

#: Row budgets for the artifacts CERBERUS actually consumes. The full release
#: is ~46.7M rows; training an unsupervised detector on every row of a single
#: behaviour adds nothing but cost, so the working artifacts are subsamples
#: taken per raw attack type (all 33 types stay represented).
PROFILES: dict[str, dict[str, int]] = {
    # CI / unit tests: fast, every label present.
    "smoke": {"max_per_class": 200, "max_benign": 3_000},
    # Training + evaluation artifact used by the detector and the paper.
    "bench": {"max_per_class": 3_000, "max_benign": 100_000},
    # Everything that survived cleaning (needs ~13 GB on disk).
    "full": {"max_per_class": 0, "max_benign": 0},
}

#: Class emitted for labels outside the taxonomy (``--keep-unknown``).
UNKNOWN_CATEGORY = "Unknown"


@dataclass
class CleanReport:
    """Row/column/label accounting for one cleaning pass."""

    rows_in: int = 0
    rows_out: int = 0
    dropped_missing: int = 0
    dropped_unknown_label: int = 0
    dropped_duplicates: int = 0
    dropped_by_cap: int = 0
    ambiguous_flows: int = 0
    features_present: list[str] = field(default_factory=list)
    features_missing: list[str] = field(default_factory=list)
    dropped_columns: list[str] = field(default_factory=list)
    label_column: str | None = None
    label_before: dict[str, int] = field(default_factory=dict)
    label_after: dict[str, int] = field(default_factory=dict)
    unknown_labels: dict[str, int] = field(default_factory=dict)

    def merge(self, other: CleanReport) -> CleanReport:
        """Accumulate a second pass (one CSV chunk or file) into this one."""
        self.rows_in += other.rows_in
        self.rows_out += other.rows_out
        self.dropped_missing += other.dropped_missing
        self.dropped_unknown_label += other.dropped_unknown_label
        self.dropped_duplicates += other.dropped_duplicates
        self.dropped_by_cap += other.dropped_by_cap
        self.ambiguous_flows += other.ambiguous_flows
        self.features_present = other.features_present or self.features_present
        self.features_missing = other.features_missing or self.features_missing
        self.dropped_columns = other.dropped_columns or self.dropped_columns
        self.label_column = other.label_column or self.label_column
        for key, value in other.label_before.items():
            self.label_before[key] = self.label_before.get(key, 0) + value
        for key, value in other.label_after.items():
            self.label_after[key] = self.label_after.get(key, 0) + value
        for key, value in other.unknown_labels.items():
            self.unknown_labels[key] = self.unknown_labels.get(key, 0) + value
        return self

    def as_dict(self) -> dict[str, object]:
        """JSON-serializable view, suitable for a data card."""
        return {
            "rows": {
                "in": self.rows_in,
                "out": self.rows_out,
                "dropped_missing_features": self.dropped_missing,
                "dropped_unknown_label": self.dropped_unknown_label,
                "dropped_duplicates": self.dropped_duplicates,
                "dropped_by_cap": self.dropped_by_cap,
            },
            "ambiguous_flows": self.ambiguous_flows,
            "features": {
                "count": len(self.features_present),
                "present": self.features_present,
                "missing": self.features_missing,
            },
            "dropped_columns": self.dropped_columns,
            "label_column": self.label_column,
            "label_before": dict(sorted(self.label_before.items())),
            "label_after": dict(sorted(self.label_after.items())),
            "unknown_labels": dict(sorted(self.unknown_labels.items())),
        }


@dataclass
class DedupeResult:
    """Output of one :func:`dedupe_frame` pass."""

    frame: pd.DataFrame
    dropped: int
    ambiguous: int
    seen_rows: np.ndarray
    seen_pairs: np.ndarray


def pick_label_column(df: pd.DataFrame) -> str | None:
    """Return the raw label column, preferring the fine-grained text one.

    The HuggingFace mirror carries ``Label`` (text) and ``label`` (0/1).
    Both normalize to ``label``, so the choice has to be made on dtype
    before renaming — otherwise the 0/1 column wins and every value is
    reported as an unknown label.
    """
    candidates = [c for c in df.columns if normalize_column(c) == LABEL_COLUMN]
    if not candidates:
        return None
    for candidate in candidates:
        if not is_numeric_dtype(df[candidate]):
            return candidate
    return candidates[0]


def feature_rename_map(df: pd.DataFrame, report: CleanReport) -> dict[str, str]:
    """Map raw column spellings to the canonical schema, recording gaps."""
    mapping: dict[str, str] = {}
    taken: set[str] = set()
    for raw in df.columns:
        canonical = normalize_column(raw)
        if canonical in FEATURE_COLUMNS and canonical not in taken:
            mapping[raw] = canonical
            taken.add(canonical)
    report.features_present = list(mapping.values())
    report.features_missing = [c for c in FEATURE_COLUMNS if c not in taken]
    report.dropped_columns = [
        str(c) for c in df.columns if c not in mapping and c != report.label_column
    ]
    return mapping


def _looks_binary_labels(values: pd.Series) -> bool:
    """True when a label column holds only 0/1 (the mirror's derived column)."""
    unique = set(pd.unique(values.astype(str)))
    return bool(unique) and unique <= {"0", "1"}


def _map_categories(
    labels: pd.Series, report: CleanReport, drop_unknown: bool
) -> pd.Series:
    """Collapse 33 raw labels to the 8-class taxonomy, counting surprises."""
    mapping: dict[str, str | None] = {}
    for value in pd.unique(labels):
        try:
            mapping[value] = label_to_category(value)
        except ValueError:
            mapping[value] = None
    categories = labels.map(mapping)
    unknown_mask = categories.isna()
    if unknown_mask.any():
        counts = labels[unknown_mask].value_counts()
        report.unknown_labels = {str(k): int(v) for k, v in counts.items()}
    if not drop_unknown:
        categories = categories.fillna(UNKNOWN_CATEGORY)
    return categories


def normalize_frame(
    df: pd.DataFrame,
    *,
    strict_schema: bool = False,
    drop_unknown_labels: bool = True,
) -> tuple[pd.DataFrame, CleanReport]:
    """Normalize one chunk: canonical names, numeric dtypes, label taxonomy.

    Returns the cleaned frame plus a report. Rows with unparseable features
    (including ``inf``, which the official release produces) are dropped and
    counted — never dropped silently.
    """
    report = CleanReport(rows_in=len(df))
    label_col = pick_label_column(df)
    if label_col is None:
        raise ValueError(
            f"CSV has no label column (expected {LABEL_COLUMN!r} or 'Label')"
        )
    report.label_column = str(label_col)

    raw_labels = df[label_col].astype(str).str.strip()
    if is_numeric_dtype(df[label_col]) and _looks_binary_labels(raw_labels):
        raise ValueError(
            f"Column {label_col!r} is a binary 0/1 label with no attack type; "
            "the 33-class label is required. Use the official CSVs, or the "
            "text 'Label' column of the HuggingFace mirror."
        )

    rename = feature_rename_map(df, report)
    if strict_schema and report.features_missing:
        missing = ", ".join(report.features_missing)
        raise ValueError(f"CSV is missing canonical features: {missing}")
    if not rename:
        raise ValueError("CSV has no canonical CICIoT2023 feature columns")

    out = df[list(rename)].rename(columns=rename)
    out = out.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)

    # Keep the raw label for per-attack-type balancing and error analysis.
    out[ATTACK_TYPE_COLUMN] = raw_labels
    report.label_before = {
        str(k): int(v) for k, v in out[ATTACK_TYPE_COLUMN].value_counts().items()
    }
    out[CATEGORY_COLUMN] = _map_categories(
        out[ATTACK_TYPE_COLUMN], report, drop_unknown_labels
    )

    missing_mask = out[report.features_present].isna().any(axis=1)
    unknown_mask = out[CATEGORY_COLUMN].isna()
    keep = ~missing_mask
    if drop_unknown_labels:
        keep &= ~unknown_mask
    report.dropped_missing = int(missing_mask.sum())
    report.dropped_unknown_label = int((unknown_mask & drop_unknown_labels).sum())

    out = out.loc[keep].reset_index(drop=True)
    out[BINARY_COLUMN] = out[CATEGORY_COLUMN].map(binary_target).astype("int8")
    report.rows_out = len(out)
    report.label_after = {
        str(k): int(v) for k, v in out[CATEGORY_COLUMN].value_counts().items()
    }
    return out, report


def row_hashes(df: pd.DataFrame, columns: list[str]) -> np.ndarray:
    """Stable 64-bit hash per row over ``columns``."""
    return pd.util.hash_pandas_object(
        df[columns], index=False
    ).to_numpy(dtype=np.uint64)


def _contains(sorted_hashes: np.ndarray | None, values: np.ndarray) -> np.ndarray:
    """Vectorized ``values in sorted_hashes`` for a sorted hash array."""
    if sorted_hashes is None or sorted_hashes.size == 0 or values.size == 0:
        return np.zeros(values.size, dtype=bool)
    idx = np.searchsorted(sorted_hashes, values)
    idx[idx == sorted_hashes.size] = sorted_hashes.size - 1
    return sorted_hashes[idx] == values


def dedupe_frame(
    df: pd.DataFrame,
    columns: list[str],
    *,
    label_column: str = ATTACK_TYPE_COLUMN,
    seen_rows: np.ndarray | None = None,
    seen_pairs: np.ndarray | None = None,
) -> DedupeResult:
    """Drop exact duplicate flows, including across earlier chunks.

    ``columns`` are the feature columns. Duplicates are keyed on
    *(features, label)* so a benign twin can never shadow an attack row;
    feature vectors seen under a second label are counted as ``ambiguous``
    instead. Memory stays at two uint64 arrays (16 bytes per unique row)
    rather than holding every frame in RAM.
    """
    label_col = label_column if label_column in df.columns else CATEGORY_COLUMN
    row_hash = row_hashes(df, columns)
    pair_hash = row_hashes(df, [*columns, label_col])

    pair_duplicate = pd.Series(pair_hash).duplicated().to_numpy()
    pair_seen_before = _contains(seen_pairs, pair_hash)
    drop = pair_duplicate | pair_seen_before
    keep = ~drop

    # Ambiguous = a flow vector that also appears under another label. Counted
    # once per flow: within this chunk via groupby, across chunks by spotting a
    # new (flow, label) pair whose flow was already recorded.
    kept_flows = row_hash[keep]
    kept_pairs = pair_hash[keep]
    within = (
        int((pd.Series(kept_pairs).groupby(kept_flows).nunique() > 1).sum())
        if kept_flows.size
        else 0
    )
    across = int(
        (
            _contains(seen_rows, kept_flows)
            & ~_contains(seen_pairs, kept_pairs)
        ).sum()
    )
    ambiguous = within + across

    merged_rows = np.union1d(
        seen_rows if seen_rows is not None else np.empty(0, np.uint64), row_hash
    )
    merged_pairs = np.union1d(
        seen_pairs if seen_pairs is not None else np.empty(0, np.uint64), pair_hash
    )
    return DedupeResult(
        frame=df.loc[keep].reset_index(drop=True),
        dropped=int(drop.sum()),
        ambiguous=ambiguous,
        seen_rows=merged_rows,
        seen_pairs=merged_pairs,
    )


def cap_per_group(
    df: pd.DataFrame,
    *,
    group_col: str = ATTACK_TYPE_COLUMN,
    max_rows: int = 0,
    benign_rows: int = 0,
    seed: int = 42,
) -> tuple[pd.DataFrame, int]:
    """Deterministically cap rows per raw attack type (0 = no cap).

    Capping per raw type keeps all 33 attacks represented; capping per class
    would let a single dominant sub-type (e.g. ``DDoS-SYN_Flood``) crowd out
    the rest of its family.

    ``benign_rows`` caps ``BenignTraffic`` separately (0 = use ``max_rows``):
    an unsupervised detector needs far more benign rows than any single attack
    type, since benign is the only class it is trained on.
    """
    if df.empty or (max_rows <= 0 and benign_rows <= 0):
        return df, 0
    if group_col not in df.columns:
        group_col = CATEGORY_COLUMN

    parts = []
    for name, group in df.groupby(group_col, observed=True, sort=False):
        limit = benign_rows if (benign_rows and name == BENIGN_LABEL) else max_rows
        if limit and len(group) > limit:
            group = group.sample(n=limit, random_state=seed)
        parts.append(group)
    capped = pd.concat(parts).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return capped, len(df) - len(capped)


def assign_split(
    df: pd.DataFrame,
    *,
    group_col: str = ATTACK_TYPE_COLUMN,
    val_frac: float = 0.1,
    test_frac: float = 0.2,
    seed: int = 42,
) -> pd.DataFrame:
    """Add a stratified ``split`` column (train/val/test), deterministic in seed.

    Stratifying on the raw attack type keeps every one of the 33 behaviours in
    every split, so a per-class metric in ``test`` is never measuring a class
    the model has not seen. Groups smaller than three rows stay in ``train``.
    """
    if df.empty:
        return df.assign(**{SPLIT_COLUMN: pd.Series(dtype=object)})
    if group_col not in df.columns:
        group_col = CATEGORY_COLUMN

    split = np.full(len(df), "train", dtype=object)
    for name, positions in df.groupby(group_col, observed=True, sort=False).indices.items():
        n = len(positions)
        if n < 3:
            continue
        n_test = max(1, round(n * test_frac))
        n_val = max(1, round(n * val_frac))
        if n_test + n_val > n - 1:
            n_test = max(1, min(n_test, n - 2))
            n_val = max(1, n - 1 - n_test)
        rng = np.random.default_rng([seed, zlib.crc32(str(name).encode())])
        order = rng.permutation(n)
        split[positions[order[:n_test]]] = "test"
        split[positions[order[n_test : n_test + n_val]]] = "val"
    return df.assign(**{SPLIT_COLUMN: split})


def constant_columns(df: pd.DataFrame, columns: list[str]) -> list[str]:
    """Feature columns with a single distinct value (zero variance).

    Such columns are useless to the detector but still split SHAP/LIME
    attribution, so the caller reports or drops them explicitly.
    """
    return [c for c in columns if c in df.columns and df[c].nunique(dropna=True) <= 1]
