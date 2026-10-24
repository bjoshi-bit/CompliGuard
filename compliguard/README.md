# CompliGuard


Step 1: `ingest.py` and `main.py`. It will reads ADOP's exported tool-call logs and validates the structure, and
prints counts.

For these files:
Use Python 3.11 or later with `jsonschema`. From
`group5_adop_cyse/`, using the existing ADOP virtual environment:

```terminal
.\.venv\Scripts\python.exe -m pip install -r compliguard/requirements.txt
.\.venv\Scripts\python.exe -m compliguard.main corpus/clean/session-01.jsonl corpus/poisoned/session-01.jsonl
```

- `load_events(log_paths, schema_path)` reads the JSON and validates each line against `docs/log_record.schema.json`. It returns a list of dictionaries with `record`, `source_file`, and `line` keys.
- `load_resource_map(path)` reads the resource declarations from `config/resource-tags.json`
- `main.py` gateway file to call upon every sub functions within other files
  summary. It does not import or call the rule or reporter modules.

Override configuration paths with `--resource-map PATH` or `--schema PATH`. Run `python -m compliguard.main --help` for manual.

Inside `ingest.py`, `read_json_file` is a small helper for reading the schema and
resource map. `load_events` reads the logs one line at a time, uses the schema
to check fields and types, and saves each record with its file name and line
number. `load_resource_map` checks that each entry has a path, tags, and a
true/false approval requirement.

Successful ingestion gives `0`. Invalid JSON, unreadable files, duplicate session tasks or empty logs stop this run and exits with `2`.
