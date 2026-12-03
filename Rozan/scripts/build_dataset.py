"""Build a clean, documented CICIoT2023 artifact from raw CSVs.

Cleaning is streaming and stateful on purpose: the official release is ~46.7M
rows across many files, so chunks are normalized one at a time and duplicate
detection carries compact hash indexes instead of holding every frame in RAM.

Usage (from the repo root):

    python -m scripts.build_dataset --src data/raw --profile bench
    python -m scripts.build_dataset --src data/raw --profile smoke
    python -m scripts.build_dataset --src data/raw --profile full --no-split
    python -m scripts.build_dataset --src data/raw/hf --strict-schema

Outputs:
    <out>              cleaned table (Parquet when pyarrow is present, else .csv.gz)
    <stem>.card.json   data card: every dropped row/column/label, the row budgets
                       applied, and the train/val/test counts
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from detection.clean import (
    ATTACK_TYPE_COLUMN,
    PROFILES,
    SPLIT_COLUMN,
    SPLIT_NAMES,
    CleanReport,
    assign_split,
    cap_per_group,
    constant_columns,
    dedupe_frame,
    normalize_frame,
)
from detection.schema import BINARY_COLUMN, CATEGORY_COLUMN, FEATURE_COLUMNS

DEFAULT_OUT = Path("data/processed/ciciot2023.parquet")


def find_csvs(src: Path) -> list[Path]:
    """Accept a single CSV or a directory tree of CSVs."""
    if src.is_file():
        return [src]
    if not src.is_dir():
        raise FileNotFoundError(f"Source not found: {src}")
    return sorted(src.rglob("*.csv"))


def read_chunks(path: Path, chunk_size: int):
    """Read a CSV in chunks, falling back to latin-1 for legacy exports."""
    try:
        yield from pd.read_csv(path, chunksize=chunk_size, low_memory=False)
    except UnicodeDecodeError:
        yield from pd.read_csv(
            path, chunksize=chunk_size, low_memory=False, encoding="latin-1"
        )


def build(
    src: Path,
    *,
    rows: int | None = None,
    chunk_size: int = 200_000,
    max_per_class: int = 0,
    max_benign: int = 0,
    seed: int = 42,
    dedupe: bool = True,
    strict_schema: bool = False,
    drop_unknown_labels: bool = True,
    split: bool = True,
    val_frac: float = 0.1,
    test_frac: float = 0.2,
) -> tuple[pd.DataFrame, CleanReport, dict[str, object]]:
    """Clean every CSV under ``src`` and return (frame, report, card)."""
    files = find_csvs(src)
    if not files:
        raise FileNotFoundError(f"No .csv files under {src}")

    report = CleanReport()
    frames: list[pd.DataFrame] = []
    seen_rows = None
    seen_pairs = None
    read = 0
    features: list[str] = []

    for path in files:
        for raw in read_chunks(path, chunk_size):
            if rows is not None and read >= rows:
                break
            if rows is not None:
                raw = raw.iloc[: rows - read]
            if raw.empty:
                continue
            read += len(raw)
            cleaned, chunk_report = normalize_frame(
                raw,
                strict_schema=strict_schema,
                drop_unknown_labels=drop_unknown_labels,
            )
            features = chunk_report.features_present or features
            if dedupe and not cleaned.empty:
                result = dedupe_frame(
                    cleaned,
                    features,
                    seen_rows=seen_rows,
                    seen_pairs=seen_pairs,
                )
                seen_rows, seen_pairs = result.seen_rows, result.seen_pairs
                cleaned = result.frame
                chunk_report.dropped_duplicates = result.dropped
                chunk_report.ambiguous_flows = result.ambiguous
                chunk_report.rows_out = len(cleaned)
            report.merge(chunk_report)
            if not cleaned.empty:
                frames.append(cleaned)
        if rows is not None and read >= rows:
            break

    if not frames:
        raise ValueError("No rows survived cleaning — check the label and feature columns")

    df = pd.concat(frames, ignore_index=True)
    if max_per_class or max_benign:
        df, capped = cap_per_group(
            df, max_rows=max_per_class, benign_rows=max_benign, seed=seed
        )
        report.dropped_by_cap = capped
    if split:
        df = assign_split(df, val_frac=val_frac, test_frac=test_frac, seed=seed)

    report.rows_out = len(df)
    report.label_after = {
        str(k): int(v) for k, v in df[CATEGORY_COLUMN].value_counts().items()
    }

    constant = constant_columns(df, features)
    card = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source": {"path": str(src), "files": [str(p) for p in files]},
        "seed": seed,
        "budget": {
            "max_per_class": max_per_class,
            "max_benign": max_benign,
            "cap_applied": bool(max_per_class or max_benign),
        },
        "dedupe": dedupe,
        "split": (
            {
                "stratified_by": ATTACK_TYPE_COLUMN,
                "val_frac": val_frac,
                "test_frac": test_frac,
                "rows": (
                    {k: int(v) for k, v in df[SPLIT_COLUMN].value_counts().items()}
                    if SPLIT_COLUMN in df.columns
                    else {}
                ),
            }
            if split
            else None
        ),
        "columns": {
            "features": features,
            "labels": [CATEGORY_COLUMN, BINARY_COLUMN, ATTACK_TYPE_COLUMN]
            + ([SPLIT_COLUMN] if split else []),
            "canonical_feature_count": len(FEATURE_COLUMNS),
            "constant_features": constant,
        },
        "cleaning": report.as_dict(),
    }
    return df, report, card


def write_output(df: pd.DataFrame, out: Path) -> Path:
    """Write Parquet when possible, else a gzipped CSV. Returns the real path."""
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix == ".parquet":
        try:
            import pyarrow  # noqa: F401
        except ModuleNotFoundError:
            fallback = out.with_suffix(".csv.gz")
            print(f"! pyarrow missing — writing {fallback} instead of Parquet")
            out = fallback
    if out.suffix == ".parquet":
        df.to_parquet(out, index=False)
    else:
        df.to_csv(out, index=False, compression="gzip")
    return out


def print_summary(df: pd.DataFrame, report: CleanReport, card: dict) -> None:
    print(f"\nrows in/out      {report.rows_in:,} -> {report.rows_out:,}")
    print(f"  missing feats  {report.dropped_missing:,}")
    print(f"  unknown labels {report.dropped_unknown_label:,}")
    print(f"  duplicates     {report.dropped_duplicates:,}")
    print(f"  ambiguous      {report.ambiguous_flows:,}  (same flow, different label)")
    if report.dropped_by_cap:
        budget = card["budget"]
        print(
            f"  capped         {report.dropped_by_cap:,}"
            f"  (per type {budget['max_per_class']:,},"
            f" benign {budget['max_benign']:,})"
        )
    print(f"features         {len(report.features_present)}/{len(FEATURE_COLUMNS)}")
    if report.features_missing:
        print(f"  MISSING        {', '.join(report.features_missing)}")
    if report.unknown_labels:
        print(f"unknown labels   {report.unknown_labels}")
    constant = card["columns"]["constant_features"]
    if constant:
        print(f"constant feats   {', '.join(constant)}")

    print("\nclass distribution (after):")
    for name, count in df[CATEGORY_COLUMN].value_counts().items():
        share = 100 * count / max(len(df), 1)
        print(f"  {name:<12} {count:>9,}  {share:5.2f}%")

    if SPLIT_COLUMN in df.columns:
        counts = df[SPLIT_COLUMN].value_counts()
        total = max(len(df), 1)
        print("\nsplit (stratified by attack type):")
        for name in SPLIT_NAMES:
            n = int(counts.get(name, 0))
            print(f"  {name:<12} {n:>9,}  {100 * n / total:5.2f}%")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--src", type=Path, required=True, help="CSV file or directory")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output path")
    parser.add_argument("--rows", type=int, default=None, help="stop after N raw rows")
    parser.add_argument("--chunk-size", type=int, default=200_000)
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="full",
        help="row budget: smoke (~10k), bench (~200k) or full (no cap)",
    )
    parser.add_argument(
        "--max-per-class",
        type=int,
        default=None,
        help="override the profile: cap rows per raw attack type (0 = keep all)",
    )
    parser.add_argument(
        "--max-benign",
        type=int,
        default=None,
        help="override the profile: cap benign rows separately",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-dedupe", action="store_true", help="keep duplicate flows")
    parser.add_argument("--no-split", action="store_true", help="omit train/val/test")
    parser.add_argument("--val-frac", type=float, default=0.1)
    parser.add_argument("--test-frac", type=float, default=0.2)
    parser.add_argument(
        "--strict-schema",
        action="store_true",
        help="fail if any canonical feature column is missing (official CSVs only)",
    )
    parser.add_argument(
        "--keep-unknown",
        action="store_true",
        help="keep rows whose label is not in the 8-class taxonomy (as 'Unknown')",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    profile = PROFILES[args.profile]
    max_per_class = (
        profile["max_per_class"] if args.max_per_class is None else args.max_per_class
    )
    max_benign = profile["max_benign"] if args.max_benign is None else args.max_benign
    try:
        df, report, card = build(
            args.src,
            rows=args.rows,
            chunk_size=args.chunk_size,
            max_per_class=max_per_class,
            max_benign=max_benign,
            seed=args.seed,
            dedupe=not args.no_dedupe,
            strict_schema=args.strict_schema,
            drop_unknown_labels=not args.keep_unknown,
            split=not args.no_split,
            val_frac=args.val_frac,
            test_frac=args.test_frac,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    card["profile"] = args.profile
    written = write_output(df, args.out)
    card_path = written.parent / f"{written.name.split('.')[0]}.card.json"
    card_path.write_text(json.dumps(card, indent=2, ensure_ascii=False), encoding="utf-8")

    print_summary(df, report, card)
    print(f"\nwrote {written}  ({len(df):,} rows)")
    print(f"wrote {card_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
