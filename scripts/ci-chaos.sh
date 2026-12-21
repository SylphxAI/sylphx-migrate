#!/usr/bin/env bash
set -euo pipefail
# Filtered cargo tests normally succeed even when a rename silently drops them.
for case in tests::memory::callback_error_rolls_back_schema_and_history_for_the_entire_batch             tests::memory::writer_tokens_are_bound_to_exact_instance_and_acquisition             cdc::tests::transaction_budget_rejects_overflow_without_retaining_partial_change; do
  result=$(cargo test --locked -p sylphx-migrate --lib -- "$case" --exact)
  echo "$result"
  grep -Fq 'test result: ok. 1 passed;' <<< "$result"
done
