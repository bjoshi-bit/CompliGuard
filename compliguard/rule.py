# Check events and flag what needs review

# 1. Receive parsed events from main
# 2. Use evaluate(events) to check tools, paths, and operation results
# 3. Example rule: flag a successful git_show_worktree read using a ../ path
# 4. Create findings with the event reference, rule, path, and reason
# 5. Return the findings to main

# Keep successful access separate from failed attempts.
# Do not base decisions on scenario_tag or annotations.
# Logs alone cannot confirm PCI scope or approval.
