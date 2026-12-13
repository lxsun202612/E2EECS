"""Prepare Enron keyword statistics following the E2EECS index model."""

from __future__ import annotations

import argparse
import csv
import json
import re
import string
from collections import Counter, defaultdict
from pathlib import Path

from tqdm import tqdm


DEFAULT_TARGETS = "DB1:5000,DB2:50000,DB3:500000,DB4:5000000"
PRINTABLE_CHARS = set(string.printable)

URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b")
SUBJECT_RE = re.compile(r"^Subject:\s*(.*(?:\n[ \t].*)*)", re.IGNORECASE | re.MULTILINE)
PHRASE_SPLIT_RE = re.compile(r"[\t\r\n\f\v,.;:!?()\[\]{}<>\"'`~@#$%^&*_+=|\\/]+")
WORD_RE = re.compile(r"\b[a-z]+\b")

STOPWORDS = {
    "about", "above", "after", "again", "against", "all", "also", "and", "any",
    "are", "because", "been", "before", "being", "below", "between", "both",
    "but", "can", "cannot", "com", "could", "did", "does", "doing", "don",
    "down", "during", "each", "edu", "for", "from", "further", "had", "has",
    "have", "having", "her", "here", "hers", "him", "his", "how", "into",
    "its", "itself", "just", "more", "most", "net", "nor", "not", "now",
    "off", "once", "only", "org", "other", "our", "ours", "out", "over",
    "own", "same", "she", "should", "some", "such", "than", "that", "the",
    "their", "theirs", "them", "then", "there", "these", "they", "this",
    "those", "through", "too", "under", "until", "upon", "very", "was",
    "were", "what", "when", "where", "which", "while", "who", "whom",
    "why", "will", "with", "would", "you", "your", "yours",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepare Enron dataset statistics for the E2EECS BuildEncIndex model."
    )
    parser.add_argument("--input-dir", required=True, help="Enron dataset directory.")
    parser.add_argument("--output-dir", default="data/processed", help="Output directory.")
    parser.add_argument("--max-keywords-per-doc", type=int, default=50)
    parser.add_argument("--targets", default=DEFAULT_TARGETS)
    parser.add_argument("--dry-run", action="store_true", help="Process only the first 100 sorted files.")
    return parser.parse_args()


def parse_targets(raw_targets: str) -> list[tuple[str, int]]:
    targets: list[tuple[str, int]] = []
    for item in raw_targets.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"Invalid target '{item}'. Expected NAME:N.")
        name, value = item.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"Invalid target '{item}'. Database name is empty.")
        target_n = int(value.strip())
        if target_n < 0:
            raise ValueError(f"Invalid target '{item}'. N must be non-negative.")
        targets.append((name, target_n))
    if not targets:
        raise ValueError("At least one target database is required.")
    return targets


def sorted_files(input_dir: Path, dry_run: bool) -> list[Path]:
    files = [path for path in input_dir.rglob("*") if path.is_file()]
    files.sort(key=lambda path: path.relative_to(input_dir).as_posix())
    return files[:100] if dry_run else files


def is_binary_like(raw: bytes, text: str) -> bool:
    if b"\x00" in raw:
        return True
    if not text:
        return True
    printable_count = sum(1 for char in text if char in PRINTABLE_CHARS or char.isprintable())
    return printable_count / max(len(text), 1) < 0.85


def read_text(path: Path) -> str | None:
    raw = path.read_bytes()
    if not raw:
        return None
    text = raw.decode("utf-8", errors="ignore")
    if not text.strip() or is_binary_like(raw, text):
        return None
    return text


def extract_subject(text: str) -> str:
    match = SUBJECT_RE.search(text)
    if not match:
        return ""
    return re.sub(r"\n[ \t]+", " ", match.group(1)).strip()


def split_phrases(text: str) -> list[list[str]]:
    cleaned = URL_RE.sub(" ", text.lower())
    cleaned = EMAIL_RE.sub(" ", cleaned)
    phrases: list[list[str]] = []
    for fragment in PHRASE_SPLIT_RE.split(cleaned):
        words = [
            word
            for word in WORD_RE.findall(fragment)
            if len(word) >= 3 and word not in STOPWORDS
        ]
        if words:
            phrases.append(words)
    return phrases


def extract_keywords(text: str, max_keywords: int) -> list[str]:
    subject = extract_subject(text)
    keyword_text = f"{subject}\n{text}" if subject else text
    phrases = split_phrases(keyword_text)
    if not phrases or max_keywords <= 0:
        return []

    word_freq: Counter[str] = Counter()
    word_degree: Counter[str] = Counter()
    phrase_freq: Counter[str] = Counter()
    for phrase in phrases:
        phrase_key = " ".join(phrase)
        phrase_freq[phrase_key] += 1
        degree = len(phrase)
        for word in phrase:
            word_freq[word] += 1
            word_degree[word] += degree

    word_score = {word: word_degree[word] / word_freq[word] for word in word_freq}
    scores: dict[str, float] = {}
    for phrase_key, freq in phrase_freq.items():
        words = phrase_key.split()
        scores[phrase_key] = sum(word_score[word] for word in words) + freq

    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    return [keyword for keyword, _score in ranked[:max_keywords]]


def identifier_for(path: Path, input_dir: Path) -> str:
    return path.relative_to(input_dir).as_posix()


def build_pairs(documents: list[dict[str, object]]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for document in sorted(documents, key=lambda item: str(item["identifier"])):
        identifier = str(document["identifier"])
        keywords = sorted(set(str(keyword) for keyword in document["keywords"]))
        pairs.extend((keyword, identifier) for keyword in keywords)
    return pairs


def stats_from_pairs(pairs: list[tuple[str, str]]) -> dict[str, int]:
    identifiers = {identifier for _keyword, identifier in pairs}
    keywords = {keyword for keyword, _identifier in pairs}
    return {"n": len(identifiers), "m": len(keywords), "N": len(pairs)}


def build_db_mapping(pairs: list[tuple[str, str]]) -> dict[str, list[str]]:
    mapping: defaultdict[str, set[str]] = defaultdict(set)
    for keyword, identifier in pairs:
        mapping[keyword].add(identifier)
    return {keyword: sorted(identifiers) for keyword, identifiers in sorted(mapping.items())}


def write_documents(path: Path, documents: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for document in documents:
            handle.write(json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n")


def write_pairs(path: Path, pairs: list[tuple[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["keyword", "identifier"])
        writer.writerows(pairs)


def write_statistics(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["Database", "n", "m", "N"])
        writer.writeheader()
        writer.writerows(rows)


def prepare_dataset(args: argparse.Namespace) -> list[dict[str, object]]:
    input_dir = Path(args.input_dir).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser()
    if not output_dir.is_absolute():
        output_dir = Path.cwd() / output_dir
    output_dir = output_dir.resolve()

    if not input_dir.exists() or not input_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)
    paths = sorted_files(input_dir, args.dry_run)
    documents: list[dict[str, object]] = []

    for path in tqdm(paths, desc="Scanning files", unit="file"):
        text = read_text(path)
        if text is None:
            continue
        keywords = extract_keywords(text, args.max_keywords_per_doc)
        if not keywords:
            continue
        documents.append({"identifier": identifier_for(path, input_dir), "keywords": keywords})

    pairs = build_pairs(documents)
    enron_stats = stats_from_pairs(pairs)
    targets = parse_targets(args.targets)
    statistic_rows: list[dict[str, object]] = []

    for name, target_n in targets:
        target_pairs = pairs[:target_n]
        if len(pairs) < target_n:
            print(f"warning: {name} requested N={target_n}, but only {len(pairs)} pairs are available.")
        write_pairs(output_dir / f"{name}_pairs.csv", target_pairs)
        stats = stats_from_pairs(target_pairs)
        statistic_rows.append({"Database": name, **stats})

    statistic_rows.append({"Database": "Enron", **enron_stats})
    write_statistics(output_dir / "dataset_statistics.csv", statistic_rows)
    write_documents(output_dir / "documents_keywords.jsonl", documents)

    with (output_dir / "db_mapping.json").open("w", encoding="utf-8") as handle:
        json.dump(build_db_mapping(pairs), handle, ensure_ascii=False, sort_keys=True, indent=2)

    return statistic_rows


def main() -> None:
    args = parse_args()
    rows = prepare_dataset(args)
    print("========== Dataset Statistics ==========")
    for row in rows:
        print(f"{row['Database']} | n={row['n']} | m={row['m']} | N={row['N']}")


if __name__ == "__main__":
    main()
