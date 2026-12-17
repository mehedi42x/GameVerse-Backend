#!/usr/bin/env python3
"""Migrations must be sequentially numbered NNNN_name.sql, no gaps/dupes."""
import pathlib, re, sys
root = pathlib.Path(__file__).resolve().parent.parent
files = sorted((root / "database/migrations").glob("*.sql"))
nums, errors = [], []
for f in files:
    m = re.match(r"(\d{4})_[a-z0-9_]+\.sql$", f.name)
    if not m: errors.append(f"bad migration name: {f.name}")
    else: nums.append(int(m.group(1)))
if nums != list(range(1, len(nums) + 1)):
    errors.append(f"migration numbering not sequential: {nums}")
print("\n".join(errors) if errors else f"migrations OK: {len(files)} sequential")
sys.exit(1 if errors else 0)
