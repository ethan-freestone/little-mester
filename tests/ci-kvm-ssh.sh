# shellcheck shell=bash
# Shared SSH call path used by the hosted KVM boot-stage and later guest stages.

# shellcheck disable=SC2154
ssh_guest() {
  local remaining=$((qemu_deadline - SECONDS)) limit=${2:-20} stage_left output_file=${3:-}
  local runner="$repo_root/lib/vm/vm-stage-reporting.py"
  local -a shared_run=(python3 -I "$runner" run --timeout "$limit" --kill-after 1
    --stream-limit 262144 --operation guest_ssh)
  (( remaining > 0 )) || fail 'QEMU integration exceeded its overall bounded deadline'
  stage_left="$(stage_remaining)"
  (( remaining > stage_left )) && remaining=$stage_left
  qemu_identity_matches || fail 'test-owned QEMU identity changed before guest SSH stage'
  verify_overlay_identity || fail 'disposable guest disk identity changed before guest SSH stage'
  (( remaining < limit )) && limit=$remaining
  shared_run=(python3 -I "$runner" run --timeout "$limit" --kill-after 1
    --stream-limit 262144 --operation guest_ssh)
  if [[ -n "${stage_report_label:-}" && -n "${stage_report_token:-}" ]]; then
    shared_run+=(--stage "$stage_report_label" --stage-token "$stage_report_token"
      --progress-interval 15)
  fi
  if [[ -n "$output_file" ]]; then
    shared_run+=(--inherit-process-group)
    shared_run+=(--preserve-stdout)
  fi
  shared_run+=(--)
  if [[ -n "$output_file" ]]; then
    # Keep the private protocol log byte-exact, but sanitize the wrapper's
    # forwarded human-facing stream before it reaches CI output.
    python3 -I "$repo_root/lib/vm/bounded-log.py" "$output_file" 8192 --fail-on-overflow -- \
      "${shared_run[@]}" ssh "${ssh_args[@]}" "$1" \
      | python3 -I "$runner" sanitize 8192
  else
    "${shared_run[@]}" ssh "${ssh_args[@]}" "$1"
  fi
}
