# Read and parse ADOP logs

# 1. Receive log file paths from main
# 2. Use load_events(log_paths) to read the JSONL files line by line
# 3. Check that each event has the fields needed by the rules
# 4. Keep the file name and line number for each event
# 5. Return parsed events and report missing files or invalid lines clearly

# Read logs only; do not read resource-tags.json or change input files.
