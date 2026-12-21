### Helper Scripts

1. `local-release` -> Build + upload patched engines (`v2`/`v3`, iOS + Android `arm64`/`arm`/`x64`) for the hash in `../SNAPSHOT_HASH` (or `--hash <hash>`). Verifies patch anchors before building and verifies embedded hashes + variant markers before uploading. Flags: `--v2-only`, `--v3-only`, `--build-only`, `--upload-only`, `--shorebird`, `--hash <hash>`, `--fresh`.
2. `backfill` -> Batch runner over `local-release` for multiple snapshot hashes (`scripts/backfill '<h1 h2>' [--v2-only|--v3-only|--shorebird]`).
3. `gen_enginehash.py` -> Collects Flutter release (`enginehash.csv`), profile (`--profile` -> `enginehash_profile.csv`), and Shorebird (`--shorebird` -> `enginehash_sb.csv`) snapshot hashes. Resumes incrementally; Shorebird mode caches seen revisions under `tmp/` (use `--no-cache` to rescan). Flags: `--out CSV`, `--seed CSV`, `--workers N`, `--limit N`, `--profile`, `--shorebird`, `--no-cache`.
4. `update-enginehash` -> Refreshes all three hash CSVs and commits/pushes if changed.
5. `install-enginehash-agent` -> Optional macOS launchd installer to run `update-enginehash` weekly.
6. `dump2disasm.py` -> Generates `dump_ida.py` and `dump_ghidra.py` from `dump.dart`.
7. `frida-dump.js` -> Runtime Dart function dumper for unstripped Shorebird arm64 apps.
8. `get_flutter_engine.py` -> Extract valid Flutter engine commit hashes from `libflutter.so`.
9. `get_snapshot_hash.py` -> Extract snapshot hash from `App` or `libapp.so`.
10. `build-engine` -> Deprecated wrapper forwarding to `local-release --build-only`.
