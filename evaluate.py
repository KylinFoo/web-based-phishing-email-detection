from pathlib import Path
import pandas as pd
from parser import parse_email
from rules import evaluate_rules
from scorer import calculate_risk

DATASETS = [
    "phishing_email.csv",
    "SpamAssasin.csv",
    "Nigerian_Fraud.csv",
    "Nazario.csv",
]

THRESHOLDS = [15, 20, 30]
SAMPLE_PER_CLASS = 150
RANDOM_SEED = 42
LABEL_COL = "label"


def load_dataset(csv_path: str) -> pd.DataFrame:
  for enc in ("utf-8", "utf-8-sig", "latin1"):
    try:
      return pd.read_csv(csv_path, encoding=enc)
    except UnicodeDecodeError:
      continue
  return pd.read_csv(csv_path, encoding="latin1", errors="replace")


def safe_str(val) -> str:
  return "" if pd.isna(val) else str(val)


def build_email_text(row: pd.Series, columns) -> str:
  if "text_combined" in columns:
    return safe_str(row.get("text_combined"))

  sender = safe_str(row.get("sender"))
  subject = safe_str(row.get("subject"))
  body = safe_str(row.get("body"))
  return f"From: {sender}\nSubject: {subject}\n\n{body}"


def fmt_pct(num: int, den: int) -> str:
  if den == 0:
    return "N/A"
  return f"{(num / den) * 100:6.2f}%"


def fmt_f1(tp: int, fp: int, fn: int) -> str:
  if (tp + fp) == 0 or (tp + fn) == 0:
    return "N/A"
  prec = tp / (tp + fp)
  rec = tp / (tp + fn)
  if (prec + rec) == 0:
    return "  0.00%"
  f1 = 2 * prec * rec / (prec + rec)
  return f"{f1 * 100:6.2f}%"


def score_samples(
    eval_df: pd.DataFrame, columns
) -> tuple[list[tuple[int, float]], dict[str, int]]:
  scored = []
  rule_counts: dict[str, int] = {}

  for _, row in eval_df.iterrows():
    raw_email = build_email_text(row, columns)
    actual = int(row[LABEL_COL])
    features = parse_email(raw_email)
    triggered = evaluate_rules(features)
    score = calculate_risk(triggered)["score"]
    scored.append((actual, score))

    for rule in triggered:
      rid = str(rule.get("rule_id", "UNKNOWN"))
      rule_counts[rid] = rule_counts.get(rid, 0) + 1

  return scored, rule_counts


def print_rule_triggers(
    rule_counts: dict[str, int], total_emails: int, line_width: int
) -> None:
  print("-" * line_width)
  if not rule_counts:
    print("Rules Triggered: (None)")
    return

  print("Rules Triggered:")
  sorted_rules = sorted(rule_counts.items(), key=lambda x: (-x[1], x[0]))
  for rid, cnt in sorted_rules:
    pct = (cnt / total_emails * 100) if total_emails > 0 else 0.0
    print(f"  {rid:<36} : {cnt:4d}  ({pct:6.2f}% of sampled emails)")


def main() -> None:
  header = (
      f"{'Thresholds':<10} | {'TP':>3} {'FP':>3} {'TN':>3} {'FN':>3} | "
      f"{'Accuracy':>8} | {'Precision':>9} | {'Recall':>7} | {'F1':>7} | {'FPR':>7} | {'FNR':>7}"
  )
  sep = "-" * len(header)

  for csv_file in DATASETS:
    if not Path(csv_file).exists():
      print(f"\n[Skip] {csv_file} not found.")
      continue

    df = load_dataset(csv_file)
    df = df.dropna(subset=[LABEL_COL]).copy()
    df[LABEL_COL] = df[LABEL_COL].astype(int)

    pos_pool = df[df[LABEL_COL] == 1]
    neg_pool = df[df[LABEL_COL] == 0]

    pos_df = pos_pool.sample(
        n=min(SAMPLE_PER_CLASS, len(pos_pool)), random_state=RANDOM_SEED
    )
    neg_df = neg_pool.sample(
        n=min(SAMPLE_PER_CLASS, len(neg_pool)), random_state=RANDOM_SEED
    )
    eval_df = pd.concat([pos_df, neg_df], ignore_index=True)

    samples, rule_counts = score_samples(eval_df, df.columns)

    print(
        f"\n=== {csv_file}  (Pos={len(pos_df)}, Neg={len(neg_df)}, Total={len(eval_df)}) ==="
    )
    print(header)
    print(sep)

    for th in THRESHOLDS:
      tp = fp = tn = fn = 0
      for actual, score in samples:
        pred = 1 if score >= th else 0
        if actual == 1 and pred == 1:
          tp += 1
        elif actual == 0 and pred == 1:
          fp += 1
        elif actual == 0 and pred == 0:
          tn += 1
        elif actual == 1 and pred == 0:
          fn += 1

      total = tp + fp + tn + fn
      row_str = (
          f">= {th:<7d} | {tp:3d} {fp:3d} {tn:3d} {fn:3d} | "
          f"{fmt_pct(tp + tn, total):>8} | "
          f"{fmt_pct(tp, tp + fp):>9} | "
          f"{fmt_pct(tp, tp + fn):>7} | "
          f"{fmt_f1(tp, fp, fn):>7} | "
          f"{fmt_pct(fp, fp + tn):>7} | "
          f"{fmt_pct(fn, fn + tp):>7}"
      )
      print(row_str)

    print_rule_triggers(rule_counts, len(eval_df), len(header))


if __name__ == "__main__":
  main()