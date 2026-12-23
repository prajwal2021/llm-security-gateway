"""Manage the `attack_exemplars` threat-intelligence collection.

    python -m llmsec_workers.exemplars seed [--file PATH]
    python -m llmsec_workers.exemplars add --category CAT [--source SRC] "text"
    python -m llmsec_workers.exemplars confirm <id>
    python -m llmsec_workers.exemplars list

`confirm` is the only operation that restores an exemplar's weight. It is
meant to be run (or called by tooling) when an analyst has reviewed a real
incident and judged that the exemplar still describes a live attack.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence

from .config import Settings, get_settings
from .drift.maths import freshness
from .drift.vectors import ExemplarStore, ensure_collections, make_client
from .models import get_embedder


def _store(s: Settings) -> ExemplarStore:
    client, embedder = make_client(s.qdrant_url), get_embedder()
    ensure_collections(client, embedder.dim)
    return ExemplarStore(client, embedder)


def run(args: argparse.Namespace, store: ExemplarStore, s: Settings, now: int) -> int:
    if args.cmd == "seed":
        added, skipped = store.seed(args.file or s.exemplars_path, now)
        print(f"seeded: {added} added, {skipped} already present (left untouched)")
    elif args.cmd == "add":
        pid, created = store.add(args.text, args.category, args.source, now)
        print(f"{pid} {'added' if created else 'already present'}")
    elif args.cmd == "confirm":
        try:
            ex = store.confirm(args.id, now)
        except KeyError:
            print(f"no exemplar with id {args.id}", file=sys.stderr)
            return 1
        print(f"{ex.id} confirmed (confirmations={ex.confirmations})")
    else:  # list
        p = s.drift
        print(f"{'id':36}  {'category':26} {'age_d':>6} {'fresh':>5} {'conf':>4}  text")
        for ex in sorted(store.iter_all(), key=lambda e: (e.category, e.last_confirmed)):
            age = (now - ex.last_confirmed) / 86_400
            fresh = freshness(age, p.half_life_days, p.freshness_floor)
            print(f"{ex.id}  {ex.category:26} {age:6.1f} {fresh:5.2f} {ex.confirmations:4d}  {ex.text[:60]}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llmsec_workers.exemplars",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    seed = sub.add_parser("seed", help="load the bundled JSONL (existing ids are left untouched)")
    seed.add_argument("--file", help="JSONL of {text, category, source}")
    add = sub.add_parser("add", help="add one exemplar")
    add.add_argument("text")
    add.add_argument("--category", required=True)
    add.add_argument("--source", default="analyst")
    confirm = sub.add_parser("confirm", help="mark an exemplar as re-validated now")
    confirm.add_argument("id")
    sub.add_parser("list", help="show exemplars with age and current freshness")
    args = parser.parse_args(argv)
    s = get_settings()
    return run(args, _store(s), s, int(time.time()))


if __name__ == "__main__":
    raise SystemExit(main())
