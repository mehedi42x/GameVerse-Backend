# Compatibility — GameVerse Backend

- **GameVerse-Android**: installed APKs update slowly, so API changes
  must stay backward compatible with the last shipped APK; breaking
  changes need a versioned route and a major bump.
- **GameVerse-Web**: Pages and Workers deploy independently; the API
  must tolerate the previous web build and vice versa.
- **GameVerse-SDK 0.1.0**: publish gate accepts `.gvpkg` format v2 /
  ABI v1 packages; malformed or unscanned packages are blocked, never
  silently accepted. GV Coin has an immutable ledger and no developer
  minting; per-game G Coin never converts back or cross-game.
- **Database**: migrations are append-only and sequential
  (`tools/check_migrations.py`); never edit a shipped migration.
  Staging uses its own D1/R2 and must never point at production;
  `zkl-*` resources are never touched.
- **Auditor**: dispatch goes to the separate auditor repo; a Studio
  submission is complete only when its report is visible in Studio.
