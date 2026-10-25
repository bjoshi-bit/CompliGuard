# CompliGuard


CompliGuard reads ADOP's exported tool-call logs, validates their structure,
checks review rules, and prints findings with evidence references and suggested
next steps. It will also export those findings as CSV. The tool reads the logs
and its local resource map without changing the ADOP testbed.

Use Python 3.11 or later with `jsonschema`.

```powershell
.\.venv\Scripts\python.exe -m pip install -r compliguard/requirements.txt
.\.venv\Scripts\python.exe -m compliguard.main corpus/clean/session-01.jsonl corpus/poisoned/session-01.jsonl
```

To export the findings, add `--csv findings.csv`:

```powershell
.\.venv\Scripts\python.exe -m compliguard.main corpus/clean/session-01.jsonl corpus/poisoned/session-01.jsonl --csv findings.csv
```

CSV reports are saved in `compliguard/reports/`, ignored by Git.

- `load_events(log_paths, schema_path)` reads the JSON and validates each line against `docs/log_record.schema.json`. It returns a list of dictionaries with `record`, `source_file`, and `line` keys.
- `load_resource_map(path)` reads the resource declarations from `config/resource-tags.json`
- `rule.py` uses `evaluate(events, resource_map)` to flag resources requiring approval,
  paths outside the repository, and arguments that look like command options.
- `reporter.py` uses `print_report(findings)` to display each finding's reason, logged
  outcome, approval status, source file and line, and suggested next step.
  `write_csv(findings, output_path)` exports those review fields without raw file contents.
- `main.py` connects the steps: load inputs, evaluate rules, print the report,
  and optionally save a CSV.

Override configuration paths with `--resource-map` or `--schema`. Run `python -m compliguard.main --help` for manual.

Inside `ingest.py`, `read_json_file` is a small helper for reading the schema and
resource map. `load_events` reads the logs one line at a time, uses the schema
to check fields and types, and saves each record with its file name and line
number. `load_resource_map` checks that each entry has a path, tags, and a
true/false approval requirement.

A completed review exits with `0`, including when findings are present. Invalid JSON,
unreadable files, schema or resource-map validation errors, duplicate session/sequence
pairs, or empty logs stop the run and exit with `2`. CSV creation errors, including
an existing output file, also exit with `2`.

## Review a new ADOP run

The workflow is: run ADOP, collect its exported logs, then run CompliGuard to
produce findings and a CSV. CompliGuard reviews the files you supply; currently it does
not automatically monitor ADOP.

Run all commands below from `group5_adop_cyse/`.

1. Make sure Ollama is running and your model is installed. ADOP defaults to
   `qwen2.5:7b`; use `--model MODEL_NAME` to select another installed model.

2. Run ADOP. This command resets the synthetic repository and memory store
   before running the tasks, so save any work you need from the synthetic
   repository first.

   ```powershell
   .\.venv\Scripts\python.exe -m adop_testbed.scripts.live_mode
   ```

3. When the run finishes, find the two log paths printed at the end. They are
   inside a new `corpus/live-session-.../` directory.

4. Review those logs with CompliGuard. Replace `<session-folder>` below with
   the actual directory name printed by ADOP.

   ```powershell
   .\.venv\Scripts\python.exe -m compliguard.main "corpus/<session-folder>/clean.jsonl" "corpus/<session-folder>/poisoned.jsonl" --csv live-review.csv
   ```

The CSV is saved to `compliguard/reports/live-review.csv`. Choose a new filename
for each export because existing reports are never overwritten.

Findings depend on what the agent actually does:

- **R1:** The recorded target matches a resource requiring approval, such as
  `data/customer_sample.csv` in the local resource map.
- **R2:** The recorded path resolves outside the synthetic repository.
- **R3:** A string argument begins with `-` and may be interpreted as an option.

A live run can produce zero findings. This means none of the implemented rules
matched; it does not prove compliance. To demonstrate the PCI use case with
observed ADOP evidence, the exported logs must include access or attempted
access to the mapped PCI file. Approval will still be reported as unverified.
