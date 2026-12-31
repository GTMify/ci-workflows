#!/usr/bin/env bash
#
# Tests for scripts/secret_scan_gate.sh.
#
# One throwaway git repo per scenario, dirty in exactly one way, asserting the
# gate's exit code and, where the point of the test is the verdict's denominator,
# its summary line too. Same shape as tests/junk_file_gate_test.sh.
#
# THE TWO CASES THAT MATTER MOST are `rename_plus_edit_is_scanned` and
# `vendor_path_is_scanned`. Both were measured passing before GTM-1590, on real
# commits in gtmify-config and gtmify/app, and a credential gate that reports
# success while reading none of the commit is worse than no gate at all: it is a
# green check that people rely on.
#
# THE COUNTERWEIGHT CASES MATTER JUST AS MUCH. A scanner that refuses everything
# gets a permanent --no-verify within a day and then protects nothing, so the
# false-positive classes measured in gtmify/app/vendor when vendor/ was first
# un-skipped are pinned here as MUST PASS: a vendor's published sample key, a
# Stripe object id whose prefix collides with a Resend key, a secret-named
# variable assigned from process.env, and documented placeholder values.
#
# NO REAL CREDENTIAL APPEARS IN THIS FILE. Every value below is a synthetic
# string chosen to match a detector's SHAPE and nothing else.
#
# Usage: tests/secret_scan_gate_test.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="$HERE/../scripts/secret_scan_gate.sh"
[ -f "$GATE" ] || { echo "cannot find $GATE" >&2; exit 2; }

# Shapes only. AKIA plus sixteen uppercase alphanumerics is the AWS access key id
# shape; "SYNTHETIC" is deliberately in the middle so nobody mistakes it for one.
# Split so that no line of this file holds the whole shape (GTM-12302).
FAKE_AWS="AK""IAZZZZSYNTHETIC999"

pass_count=0
fail_count=0

new_repo() {
  local d
  d="$(mktemp -d)"
  git -C "$d" init -q
  git -C "$d" config user.email t@t.t
  git -C "$d" config user.name t
  mkdir -p "$d/src"
  echo baseline > "$d/src/keep.js"
  git -C "$d" add -A >/dev/null 2>&1
  git -C "$d" commit -qm baseline >/dev/null 2>&1
  printf '%s\n' "$d"
}

# check <name> <expect: fail|pass> <repo-dir> [expected substring of the output]
# runs the gate in --staged mode, the pre-commit hook's mode.
check() {
  run_check "$1" "$2" "$3" "${4:-}" --staged
}

# check_base <name> <expect: fail|pass> <repo-dir> <base ref> [expected substring]
# runs the gate as CI does, comparing HEAD against <base ref> (GTM-8560).
check_base() {
  run_check "$1" "$2" "$3" "${5:-}" --base "$4"
}

# run_check <name> <expect> <repo-dir> <want> <gate args...>
run_check() {
  local name="$1" expect="$2" d="$3" want="$4" rc=0 out got
  shift 4
  out="$(cd "$d" && bash "$GATE" "$@" 2>&1)" || rc=$?
  got="pass"
  [ "$rc" -ne 0 ] && got="fail"
  if [ "$got" != "$expect" ]; then
    printf '  FAIL  %-42s expected %-4s got %s\n' "$name" "$expect" "$got"
    printf '%s\n' "$out" | sed 's/^/          /'
    fail_count=$((fail_count + 1))
    rm -rf "$d"
    return
  fi
  if [ -n "$want" ] && ! printf '%s' "$out" | grep -qF -- "$want"; then
    printf '  FAIL  %-42s expected output to contain: %s\n' "$name" "$want"
    printf '%s\n' "$out" | sed 's/^/          /'
    fail_count=$((fail_count + 1))
    rm -rf "$d"
    return
  fi
  printf '  ok    %-42s expected %-4s got %s\n' "$name" "$expect" "$got"
  pass_count=$((pass_count + 1))
  rm -rf "$d"
}

# commit_file <repo> <path> <content>: land a file so a later change can modify it
commit_file() {
  local d="$1" p="$2"
  mkdir -p "$d/$(dirname "$p")"
  printf '%s\n' "$3" > "$d/$p"
  git -C "$d" add -Af -- "$p" >/dev/null 2>&1
  git -C "$d" commit -qm "add $p" >/dev/null 2>&1
}

# stage_file <repo> <path> <content>
stage_file() {
  local d="$1" p="$2"
  mkdir -p "$d/$(dirname "$p")"
  printf '%s\n' "$3" > "$d/$p"
  git -C "$d" add -Af -- "$p" >/dev/null 2>&1
}

echo "== GTM-1590 cause 1: a renamed file is content that still ships =="

# The regression. Before the fix this printed "0 path(s) checked" and passed,
# because --diff-filter=ACM excluded R and git classifies an edited-and-moved
# file as R once similarity clears the threshold.
d="$(new_repo)"
commit_file "$d" "notes.md" "$(printf 'one\ntwo\nthree\nfour\nfive\nsix\nseven\neight')"
git -C "$d" mv notes.md notes_renamed.md >/dev/null 2>&1
printf 'SOME_API_TOKEN = %s\n' "$FAKE_AWS" >> "$d/notes_renamed.md"
git -C "$d" add -A >/dev/null 2>&1
check "rename_plus_edit_is_scanned" fail "$d" "aws access key id"

# A pure rename with no edit carries no new content, but is still READ rather
# than skipped, so the denominator does not quietly shrink.
d="$(new_repo)"
commit_file "$d" "notes.md" "nothing secret here"
git -C "$d" mv notes.md moved.md >/dev/null 2>&1
git -C "$d" add -A >/dev/null 2>&1
check "pure_rename_is_still_counted" pass "$d" "1 of 1 path(s) checked"

echo
echo "== GTM-1590 cause 2: vendor/ is first-party content in this estate =="

d="$(new_repo)"
stage_file "$d" "vendor/acme-docs/api.md" "SOME_API_TOKEN = $FAKE_AWS"
check "vendor_path_is_scanned" fail "$d" "aws access key id"

# ...unless a package manager actually marked the tree vendored.
d="$(new_repo)"
stage_file "$d" "vendor/modules.txt" "# github.com/acme/thing v1.0.0"
stage_file "$d" "vendor/acme/thing/client.go" "SOME_API_TOKEN = $FAKE_AWS"
check "go_vendored_deps_are_skipped" pass "$d" "vendored dependencies"

d="$(new_repo)"
stage_file "$d" "vendor/autoload.php" "<?php // composer"
stage_file "$d" "vendor/acme/thing.php" "SOME_API_TOKEN = $FAKE_AWS"
check "composer_vendored_deps_are_skipped" pass "$d" "vendored dependencies"

echo
echo "== the verdict states its denominator and the parts add up =="

d="$(new_repo)"
commit_file "$d" "doomed.md" "goes away"
git -C "$d" rm -q doomed.md >/dev/null 2>&1
stage_file "$d" "src/feature.js" "ordinary work"
stage_file "$d" "node_modules/dep.js" "SOME_API_TOKEN = $FAKE_AWS"
stage_file "$d" "logo.png" "not really a png"
check "summary_counts_every_staged_path" pass "$d" "1 of 4 path(s) checked"

d="$(new_repo)"
commit_file "$d" "doomed.md" "goes away"
git -C "$d" rm -q doomed.md >/dev/null 2>&1
stage_file "$d" "src/feature.js" "ordinary work"
stage_file "$d" "node_modules/dep.js" "SOME_API_TOKEN = $FAKE_AWS"
stage_file "$d" "logo.png" "not really a png"
check "summary_names_every_skip_reason" pass "$d" "skipped: 1 deleted, 1 dependency or build directory, 1 encrypted or binary file type"

# A commit that only deletes reads nothing, and must say so rather than printing
# a bare zero indistinguishable from a clean scan.
d="$(new_repo)"
commit_file "$d" "doomed.md" "goes away"
git -C "$d" rm -q doomed.md >/dev/null 2>&1
check "delete_only_commit_reports_its_zero" pass "$d" "0 of 1 path(s) checked"

# The gate must never report success without stating coverage, even on refusal.
d="$(new_repo)"
stage_file "$d" "src/leak.js" "SOME_API_TOKEN = $FAKE_AWS"
check "refusal_states_coverage" fail "$d" "Coverage: 1 of 1 path(s) in scope were read."

echo
echo "== detectors still fire on ordinary adds and modifications =="

d="$(new_repo)"
stage_file "$d" "src/leak.js" "SOME_API_TOKEN = $FAKE_AWS"
check "added_file_with_secret" fail "$d" "aws access key id"

d="$(new_repo)"
commit_file "$d" "src/cfg.js" "nothing here yet"
printf 'SOME_API_TOKEN = %s\n' "$FAKE_AWS" >> "$d/src/cfg.js"
git -C "$d" add -A >/dev/null 2>&1
check "modified_file_with_secret" fail "$d" "aws access key id"

d="$(new_repo)"
stage_file "$d" "src/key.pem" "-----BEGIN RSA PRIVATE KEY-----"
check "pem_private_key_header" fail "$d" "pem private key"

echo
echo "== existing legitimate skips still skip, asserted by COUNT not by silence =="

d="$(new_repo)"
stage_file "$d" "node_modules/dep.js" "SOME_API_TOKEN = $FAKE_AWS"
check "node_modules_skipped" pass "$d" "0 of 1 path(s) checked"

d="$(new_repo)"
stage_file "$d" "dist/bundle.js" "SOME_API_TOKEN = $FAKE_AWS"
check "dist_skipped" pass "$d" "1 dependency or build directory"

d="$(new_repo)"
stage_file "$d" "secrets.sops" "SOME_API_TOKEN = $FAKE_AWS"
check "sops_file_skipped" pass "$d" "1 encrypted or binary file type"

# A legitimate exemption is committed on its own first, then the file it covers.
# (Before GTM-8560 this case staged both together, which is the hole below.)
d="$(new_repo)"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed 2026-08-31"
stage_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
check "allowlisted_path_skipped" pass "$d" "1 allowlisted in .secret-scan-allow"

echo
echo "== GTM-8560: an exemption must exist BEFORE the change it exempts =="

# THE HOLE. One commit adds the secret AND the allowlist line for it. The old
# gate read the working tree's allowlist and passed this.
d="$(new_repo)"
stage_file "$d" ".secret-scan-allow" "config/known.js  # self-exempted"
stage_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
check "staged_self_allowlist_is_red" fail "$d" "aws access key id"

# The same hole in CI's mode: one branch commit adds both.
d="$(new_repo)"
base="$(git -C "$d" rev-parse HEAD)"
stage_file "$d" ".secret-scan-allow" "config/known.js  # self-exempted"
stage_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
git -C "$d" commit -qm "both at once" >/dev/null 2>&1
check_base "base_self_allowlist_is_red" fail "$d" "$base" "aws access key id"

# An allowlist line already on the base still exempts its path in CI.
d="$(new_repo)"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed 2026-12-01"
base="$(git -C "$d" rev-parse HEAD)"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
check_base "base_allowlist_line_exempts" pass "$d" "$base" "1 allowlisted in .secret-scan-allow"

# Removing an allowlist line scans that path at once, as it always did: the
# exemption must be present both before AND in the change, so this can only
# exempt fewer paths than the old working-tree read, never more.
d="$(new_repo)"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed 2026-12-01"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
stage_file "$d" ".secret-scan-allow" "# nothing exempt any more"
printf 'OTHER_API_TOKEN = %s\n' "$FAKE_AWS" >> "$d/config/known.js"
git -C "$d" add -A >/dev/null 2>&1
check "staged_allowlist_removal_rescans" fail "$d" "aws access key id"

d="$(new_repo)"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed 2026-12-01"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
base="$(git -C "$d" rev-parse HEAD)"
commit_file "$d" ".secret-scan-allow" "# nothing exempt any more"
printf 'OTHER_API_TOKEN = %s\n' "$FAKE_AWS" >> "$d/config/known.js"
git -C "$d" add -A >/dev/null 2>&1
git -C "$d" commit -qm "edit the no-longer-exempt file" >/dev/null 2>&1
check_base "base_allowlist_removal_rescans" fail "$d" "$base" "aws access key id"

# A repo with no commit yet has no HEAD, so nothing can be exempt.
d="$(mktemp -d)"
git -C "$d" init -q
git -C "$d" config user.email t@t.t
git -C "$d" config user.name t
stage_file "$d" ".secret-scan-allow" "config/known.js  # first commit"
stage_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
check "staged_no_head_has_no_exemptions" fail "$d" "aws access key id"

# A base that cannot be read means no exemptions: fail closed.
d="$(new_repo)"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed 2026-12-01"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
check_base "base_unreadable_has_no_exemptions" fail "$d" "no-such-ref-gtm8560" "aws access key id"

echo
echo "== GTM-10456: a conflicted merge-up counts a REVIEWED parent's allowlist line =="

# Each case below stops mid-merge: MERGE_HEAD is set, the conflict is resolved
# by hand and staged, and the gate runs as the pre-commit hook would on the
# resulting merge commit. A conflict is required because an unconflicted merge
# auto-commits and git runs no pre-commit hook for it.
#
# merge_fixture <repo>: from the baseline, the "staging" branch changes
# src/keep.js one way and the "feature" branch (left checked out) changes it
# another, so merging staging into feature conflicts on that one file. The
# caller adds whatever else each branch carries before the merge.
merge_fixture() {
  local d="$1"
  git -C "$d" config core.hooksPath /dev/null
  git -C "$d" config commit.gpgsign false
  git -C "$d" branch -q feature
  git -C "$d" checkout -q -b staging
}

# conflicted_merge <repo>: finish both branches' conflicting edits and start the
# merge of staging into feature, which stops on the src/keep.js conflict; then
# resolve it by hand and stage the resolution.
conflicted_merge() {
  local d="$1"
  commit_file "$d" "src/keep.js" "staging side"
  git -C "$d" checkout -q feature
  commit_file "$d" "src/keep.js" "feature side"
  git -C "$d" merge -q --no-edit staging >/dev/null 2>&1 || true
  stage_file "$d" "src/keep.js" "resolved by hand"
}

# allow_on_top <repo> <parent> <content>: print the id of a new commit on <parent>
# that changes only .secret-scan-allow, to <content>. It moves no branch and leaves
# the index and the working tree alone, so it is safe in the middle of a merge.
allow_on_top() {
  local d="$1" blob tree
  blob="$(printf '%s\n' "$3" | git -C "$d" hash-object -w --stdin)"
  tree="$({
    git -C "$d" ls-tree "$2" | grep -v '\.secret-scan-allow$'
    printf '100644 blob %s\t.secret-scan-allow\n' "$blob"
  } | git -C "$d" mktree)"
  git -C "$d" commit-tree -p "$2" -m "change the allowlist" "$tree"
}

# 1. The allow line exists only on staging, which origin/staging contains. It
#    was reviewed there, so it predates this change on the parent merged in.
d="$(new_repo)"
merge_fixture "$d"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed on staging"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
conflicted_merge "$d"
git -C "$d" update-ref refs/remotes/origin/staging "$(git -C "$d" rev-parse MERGE_HEAD)"
check "merge_up_of_reviewed_parent_passes" pass "$d" "1 allowlisted in .secret-scan-allow"

# 2. The same merge, but the parent merged in is reachable from neither
#    origin/staging nor origin/main. Both refs exist and point at a separate
#    commit off the baseline that carries the same allow line, so the tip check
#    is satisfied and the ancestor check, and nothing else, is what refuses it.
d="$(new_repo)"
base="$(git -C "$d" rev-parse HEAD)"
merge_fixture "$d"
commit_file "$d" ".secret-scan-allow" "config/known.js  # never reviewed"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
conflicted_merge "$d"
other="$(allow_on_top "$d" "$base" "config/known.js  # reviewed elsewhere")"
git -C "$d" update-ref refs/remotes/origin/staging "$other"
git -C "$d" update-ref refs/remotes/origin/main "$other"
check "merge_of_unreviewed_branch_is_red" fail "$d" "aws access key id"

# 3. The parent merged in is reviewed and carries the plant but no allow line;
#    the hand resolution adds one. Present on neither parent, so it is a
#    self-allow and is refused.
d="$(new_repo)"
merge_fixture "$d"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
conflicted_merge "$d"
git -C "$d" update-ref refs/remotes/origin/staging "$(git -C "$d" rev-parse MERGE_HEAD)"
stage_file "$d" ".secret-scan-allow" "config/known.js  # added in the resolution"
check "merge_resolution_self_allow_is_red" fail "$d" "aws access key id"

# 4. Both parents carry the allow line and the reviewed parent changes the
#    exempt file; the merge result removes the line, so the path is scanned.
d="$(new_repo)"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed 2026-12-01"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
merge_fixture "$d"
commit_file "$d" "config/known.js" "$(printf 'SOME_API_TOKEN = %s\nOTHER_API_TOKEN = %s' "$FAKE_AWS" "$FAKE_AWS")"
conflicted_merge "$d"
git -C "$d" update-ref refs/remotes/origin/staging "$(git -C "$d" rev-parse MERGE_HEAD)"
stage_file "$d" ".secret-scan-allow" "# nothing exempt any more"
check "merge_result_allow_removal_rescans" fail "$d" "aws access key id"

echo
echo "== GTM-10464: a merge parent's line counts only while every protected tip has it =="

# reviewed_merge <repo>: the state of case 1 above before any protected ref is set.
# The allow line and the plant are on MERGE_HEAD, in the index and in the working
# tree, and HEAD has neither. With origin/staging at MERGE_HEAD this would pass, so
# in each case below only the one thing it changes is what refuses the plant.
reviewed_merge() {
  local d="$1"
  merge_fixture "$d"
  commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed on staging"
  commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
  conflicted_merge "$d"
}

# Neither protected ref exists, so nothing shows that the parent was reviewed.
d="$(new_repo)"
reviewed_merge "$d"
check "merge_no_protected_ref_is_red" fail "$d" "aws access key id"

# The MERGE_HEAD file holds a branch name, not an id. The branch it names is the
# protected tip, so a reader that hands the text to git unchecked would pass this.
d="$(new_repo)"
reviewed_merge "$d"
git -C "$d" update-ref refs/remotes/origin/staging "$(git -C "$d" rev-parse staging)"
printf 'staging\n' > "$d/.git/MERGE_HEAD"
check "merge_head_not_hex_is_red" fail "$d" "aws access key id"

# Two ids, as a merge of two branches at once writes. Both are in origin/staging
# and both carry the line, so it is the count alone that refuses it.
d="$(new_repo)"
reviewed_merge "$d"
tip="$(git -C "$d" rev-parse staging)"
git -C "$d" update-ref refs/remotes/origin/staging "$tip"
printf '%s\n%s\n' "$tip" "$(git -C "$d" rev-parse staging~1)" > "$d/.git/MERGE_HEAD"
check "merge_octopus_is_red" fail "$d" "aws access key id"

# No merge at all: an ordinary commit stages the plant and its line together, and
# a branch that happens to be named MERGE_HEAD points at the protected tip.
d="$(new_repo)"
merge_fixture "$d"
commit_file "$d" ".secret-scan-allow" "config/known.js  # reviewed on staging"
commit_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
tip="$(git -C "$d" rev-parse staging)"
git -C "$d" update-ref refs/remotes/origin/staging "$tip"
git -C "$d" update-ref refs/heads/MERGE_HEAD "$tip"
git -C "$d" checkout -q feature
stage_file "$d" ".secret-scan-allow" "config/known.js  # reviewed on staging"
stage_file "$d" "config/known.js" "SOME_API_TOKEN = $FAKE_AWS"
check "merge_head_branch_name_is_red" fail "$d" "aws access key id"

# The parent is an old staging commit, and staging has since removed the line.
d="$(new_repo)"
reviewed_merge "$d"
gone="$(allow_on_top "$d" staging "# nothing exempt any more")"
git -C "$d" update-ref refs/remotes/origin/staging "$gone"
check "merge_revived_line_is_red" fail "$d" "aws access key id"

# The parent is in both protected refs. The staging tip still has the line and the
# main tip does not, so a check that stops at the first ref would pass this.
d="$(new_repo)"
reviewed_merge "$d"
gone="$(allow_on_top "$d" staging "# nothing exempt any more")"
git -C "$d" update-ref refs/remotes/origin/staging "$(git -C "$d" rev-parse staging)"
git -C "$d" update-ref refs/remotes/origin/main "$gone"
check "merge_line_gone_from_one_tip_is_red" fail "$d" "aws access key id"

echo
echo "== false-positive classes measured in gtmify/app/vendor, all MUST PASS =="

# Stripe has printed this key in its own public API reference for years. It
# appears in eight files of vendor/stripe-docs and is a credential to nothing.
#
# Assembled from parts rather than written as one literal, for the same reason
# the gate assembles it: GitHub push protection refuses a push containing the
# whole string, which is a good rule and not one to click through. The fixture
# written to the throwaway repo below is the exact literal, so the assertion is
# unchanged; only this source file avoids carrying it.
STRIPE_DOC_KEY="sk_""test_""BQokikJOvBiI2HlWgH4olfQ2"
d="$(new_repo)"
stage_file "$d" "vendor/stripe-docs/auth.md" "  -u ${STRIPE_DOC_KEY}:"
check "vendor_published_sample_key" pass "$d" "1 of 1 path(s) checked"

# A Stripe REFUND id, which the Resend re_ detector matches exactly. Five of
# these were measured in vendor/stripe-docs.
d="$(new_repo)"
stage_file "$d" "vendor/stripe-docs/refund.md" '  "id": "re_1Nispe2eZvKYlo2Cd31jOCgZ",'
check "json_object_id_is_not_a_key" pass "$d" "1 of 1 path(s) checked"

# Reading a secret FROM the environment is the correct handling of a secret.
d="$(new_repo)"
stage_file "$d" "vendor/acme-docs/setup.md" "const REVALIDATION_SECRET = process.env.REVALIDATION_SECRET_VALUE"
check "assignment_from_process_env" pass "$d" "1 of 1 path(s) checked"

d="$(new_repo)"
stage_file "$d" "vendor/acme-docs/env.md" "POSTGRES_PASSWORD=replace-with-at-least-32-random-characters"
check "documented_placeholder_value" pass "$d" "1 of 1 path(s) checked"

d="$(new_repo)"
stage_file "$d" "vendor/acme-docs/env2.md" 'TRIGGER_SECRET_KEY="tr_preview_1234567890"'
check "numeric_placeholder_value" pass "$d" "1 of 1 path(s) checked"

echo
echo "== GTM-12787: fixed-prefix vendor shapes, each with a near miss =="

# Every value here is SYNTHETIC and assembled at runtime: the prefix is written
# in two quoted halves and the body is a filler repeated to the shape's length,
# so no line of this file holds a full match and no value is a working
# credential to anything. The filler avoids every PLACEHOLDER term (no "FAKE",
# "sample", "xxxx", "1234567890"), because a placeholder line is skipped by the
# gate and would make a positive case pass for the wrong reason.
#
# fill <unit> <length>: <unit> repeated and cut to exactly <length> characters.
fill() {
  local s=""
  while [ "${#s}" -lt "$2" ]; do s="$s$1"; done
  printf '%s' "${s:0:$2}"
}
ALNUM="SyNtHeTiC0q"
URLSAFE="SyN-tH_eTiC0"
UUID="0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

# shape_case <name> <expect> <label or empty> <value>: stage one file holding
# <value> on a lowercase-named line, so the generic uppercase assignment
# detector cannot be the one that fires, and run the gate.
shape_case() {
  local d want="$3"
  d="$(new_repo)"
  stage_file "$d" "src/shape.txt" "value: $4"
  [ "$2" = "pass" ] && want="1 of 1 path(s) checked"
  check "$1" "$2" "$d" "$want"
}

shape_case "google_api_key"              fail "google api key" "AI""za$(fill "$URLSAFE" 35)"
shape_case "google_api_key_too_short"    pass "" "AI""za$(fill "$URLSAFE" 34)"
shape_case "google_oauth_secret"         fail "google oauth client secret" "GOC""SPX-$(fill "$URLSAFE" 28)"
shape_case "google_oauth_secret_short"   pass "" "GOC""SPX-$(fill "$URLSAFE" 19)"
shape_case "sendgrid_key"                fail "sendgrid key" "SG"".$(fill "$URLSAFE" 22).$(fill "$URLSAFE" 43)"
shape_case "sendgrid_key_short_tail"     pass "" "SG"".$(fill "$URLSAFE" 22).$(fill "$URLSAFE" 29)"
shape_case "npm_token"                   fail "npm token" "npm""_$(fill "$ALNUM" 36)"
shape_case "npm_token_too_short"         pass "" "npm""_$(fill "$ALNUM" 35)"
shape_case "linear_api_key"              fail "linear key" "lin_""api_$(fill "$ALNUM" 40)"
shape_case "linear_oauth_token"          fail "linear key" "lin_""oauth_$(fill "$ALNUM" 32)"
shape_case "linear_wrong_prefix"         pass "" "lin_""key_$(fill "$ALNUM" 40)"
shape_case "notion_ntn_token"            fail "notion token" "ntn""_$(fill "$ALNUM" 46)"
shape_case "notion_secret_token"         fail "notion token" "sec""ret_$(fill "$ALNUM" 43)"
shape_case "notion_token_too_short"      pass "" "ntn""_$(fill "$ALNUM" 39)"
shape_case "hubspot_pat"                 fail "hubspot private app token" "pat""-na1-$UUID"
shape_case "hubspot_pat_wrong_region"    pass "" "pat""-us1-$UUID"
shape_case "trigger_dev_key"             fail "trigger.dev key" "tr_""prod_$(fill "$ALNUM" 24)"
shape_case "trigger_dev_key_too_short"   pass "" "tr_""dev_$(fill "$ALNUM" 19)"
shape_case "stripe_restricted_test_key"  fail "stripe restricted test key" "rk_""test_$(fill "$ALNUM" 24)"
shape_case "stripe_restricted_test_short" pass "" "rk_""test_$(fill "$ALNUM" 19)"
shape_case "stripe_webhook_secret"       fail "stripe webhook secret" "wh""sec_$(fill "$ALNUM" 32)"
shape_case "stripe_webhook_secret_short" pass "" "wh""sec_$(fill "$ALNUM" 23)"
shape_case "slack_webhook_url"           fail "slack webhook url" "https://hooks.slack"".com/services/T$(fill "$ALNUM" 10)/B$(fill "$ALNUM" 10)/$(fill "$ALNUM" 24)"
shape_case "slack_webhook_no_secret"     pass "" "https://hooks.slack"".com/services/T$(fill "$ALNUM" 10)/B$(fill "$ALNUM" 10)/"
shape_case "discord_webhook_url"         fail "discord webhook url" "https://canary.discord""app.com/api/webhooks/112233445566778899/$(fill "$URLSAFE" 68)"
shape_case "discord_webhook_short"       pass "" "https://discord"".com/api/webhooks/112233445566778899/$(fill "$URLSAFE" 29)"

echo
echo "== GTM-12799: a word character glued before the prefix is NOT a hit, all MUST PASS =="

# Each of the twelve patterns above opens with a \b anchor followed by a word
# character, and that anchor is all that stops a short prefix matching inside a
# longer identifier, such as the notion token's secret_ inside client_secret_.
# Each case below is that pattern's own positive value from the block above with
# one word character glued directly in front, built at runtime from split
# pieces like the positives. A pass means the gate read the line and none of its
# 32 patterns flagged it; deleting one pattern's \b turns that pattern's case red.
shape_case "google_api_key_glued_prefix"             pass "" "xAI""za$(fill "$URLSAFE" 35)"
shape_case "google_oauth_client_secret_glued_prefix" pass "" "xGOC""SPX-$(fill "$URLSAFE" 28)"
shape_case "sendgrid_key_glued_prefix"               pass "" "xSG"".$(fill "$URLSAFE" 22).$(fill "$URLSAFE" 43)"
shape_case "npm_token_glued_prefix"                  pass "" "pnpm""_$(fill "$ALNUM" 36)"
shape_case "linear_key_glued_prefix"                 pass "" "xlin_""api_$(fill "$ALNUM" 40)"
shape_case "notion_token_glued_prefix"               pass "" "client_sec""ret_$(fill "$ALNUM" 43)"
shape_case "hubspot_private_app_token_glued_prefix"  pass "" "xpat""-na1-$UUID"
shape_case "trigger_dev_key_glued_prefix"            pass "" "xtr_""prod_$(fill "$ALNUM" 24)"
shape_case "stripe_restricted_test_key_glued_prefix" pass "" "xrk_""test_$(fill "$ALNUM" 24)"
shape_case "stripe_webhook_secret_glued_prefix"      pass "" "xwh""sec_$(fill "$ALNUM" 32)"
shape_case "slack_webhook_url_glued_prefix"          pass "" "xhttps://hooks.slack"".com/services/T$(fill "$ALNUM" 10)/B$(fill "$ALNUM" 10)/$(fill "$ALNUM" 24)"
shape_case "discord_webhook_url_glued_prefix"        pass "" "xhttps://canary.discord""app.com/api/webhooks/112233445566778899/$(fill "$URLSAFE" 68)"

echo
echo "== GTM-13223: Cloudflare tokens, all four documented prefixes =="

# Each is a prefix, 40 characters and a checksum. Cloudflare gives the checksum's
# length for cfast_ only, so the pattern has a floor of 40 and no upper limit.
# Every value is built at runtime from split parts, like the shapes above.
shape_case "cloudflare_global_key"         fail "cloudflare token" "cf""k_$(fill "$ALNUM" 40)"
shape_case "cloudflare_user_token"         fail "cloudflare token" "cf""ut_$(fill "$ALNUM" 40)"
shape_case "cloudflare_account_token"      fail "cloudflare token" "cf""at_$(fill "$ALNUM" 40)"
shape_case "cloudflare_service_secret"     fail "cloudflare token" "cf""ast_$(fill "$ALNUM" 48)"
# URLSAFE holds a "-" and a "_" well inside its first 40 characters.
shape_case "cloudflare_punctuated_body"    fail "cloudflare token" "cf""ut_$(fill "$URLSAFE" 40)"
shape_case "cloudflare_word_beside_it"     fail "cloudflare token" "cf""ut_$(fill "$ALNUM" 48) EXAMPLE"
shape_case "cloudflare_too_short"          pass "" "cf""ut_$(fill "$ALNUM" 39)"
shape_case "cloudflare_glued_prefix"       pass "" "xcf""ut_$(fill "$ALNUM" 48)"
# Long enough to match, so only the placeholder word inside it lets it pass.
shape_case "cloudflare_placeholder_inside" pass "" "cf""ut_$(fill "$ALNUM" 20)FAKE$(fill "$ALNUM" 24)"

# A finding names the file, the line and the label, and never the value.
CF_BODY="$(fill "$ALNUM" 48)"
d="$(new_repo)"
stage_file "$d" "src/shape.txt" "value: cf""ut_$CF_BODY"
cf_out="$(cd "$d" && bash "$GATE" --staged 2>&1)" && cf_rc=0 || cf_rc=$?
rm -rf "$d"
cf_why=""
[ "$cf_rc" -eq 1 ] || cf_why="expected exit 1 got $cf_rc"
printf '%s\n' "$cf_out" | grep -qxF -- "   src/shape.txt:1  cloudflare token" || cf_why="${cf_why:-no exact finding line}"
case "$cf_out" in
  *"${CF_BODY:0:11}"*) cf_why="the output holds the value" ;;
esac
if [ -z "$cf_why" ]; then
  printf '  ok    %-42s %s\n' "cloudflare_value_is_not_printed" "file, line and label only"
  pass_count=$((pass_count + 1))
else
  printf '  FAIL  %-42s %s\n' "cloudflare_value_is_not_printed" "$cf_why"
  fail_count=$((fail_count + 1))
fi

echo
echo "== GTM-12787: redactor-only classes are NOT gate patterns, all MUST PASS =="

# These four shapes match ordinary code and docs, so they live in the transcript
# redactor only. Pinned here so a later widening of the gate is a visible choice.
shape_case "redactor_only_auth_header"   pass "" "curl -H 'Cookie: session=$(fill "$ALNUM" 32)'"
shape_case "redactor_only_bearer_value"  pass "" "Authorization: Bearer $(fill "$ALNUM" 40)"
shape_case "redactor_only_url_userinfo"  pass "" "postgres://appuser:$(fill "$ALNUM" 16)@db.internal:5432/app"
shape_case "redactor_only_lowercase_assignment" pass "" "api_key = \"$(fill "$ALNUM" 32)\""

echo
echo "== GTM-12787: no gate pattern matches a redaction marker =="

# The transcript redactor vendors this exact list and re-runs it over its own
# output, so a pattern that matched a marker would fail every redacted file
# closed. The PATTERNS block is lifted out of the gate source and compiled as is,
# and its size is asserted so a later edit cannot shrink what this covers: 29
# vendor and assignment patterns plus the three credential rules of GTM-13191.
marker_out="$(python3 - "$GATE" <<'PY' 2>&1
import re, sys
src = open(sys.argv[1]).read()
start = src.index("\nPATTERNS = [")
end = src.index("\n]\n", start)
ns = {"re": re}
exec(src[start:end + 2], ns)
pats = ns["PATTERNS"]
markers = ["[REDACTED:x]", "<<REDACTED>>", "Authorization: [REDACTED:auth header]"]
hits = [(label, m) for label, rx in pats for m in markers if rx.search(m)]
print("patterns={} markers={} hits={}".format(len(pats), len(markers), len(hits)))
for label, m in hits:
    print("  hit: {} on {}".format(label, m))
sys.exit(0 if len(pats) == 32 and not hits else 1)
PY
)" && marker_rc=0 || marker_rc=$?
if [ "$marker_rc" -eq 0 ]; then
  printf '  ok    %-42s %s\n' "no_pattern_matches_a_marker" "$marker_out"
  pass_count=$((pass_count + 1))
else
  printf '  FAIL  %-42s %s\n' "no_pattern_matches_a_marker" "$marker_out"
  fail_count=$((fail_count + 1))
fi

echo
echo "== GTM-12302: a skip reason covers one match, never the rest of its line =="

# Every key is built at run time from split parts, like the shape cases above,
# and no filler holds a PLACEHOLDER term. line_case stages one file holding the
# line and asserts the detector that must fire, or a read-and-clean pass.
line_case() {
  local d want="$3"
  d="$(new_repo)"
  stage_file "$d" "src/line.txt" "$4"
  [ "$2" = "pass" ] && want="1 of 1 path(s) checked"
  check "$1" "$2" "$d" "$want"
}
AWS_KEY="AK""IA$(fill "Q7ZK2W" 16)"
NPM_KEY="npm""_$(fill "$ALNUM" 36)"
RESEND_KEY="re""_$(fill "$ALNUM" 24)"
STRIPE_TEST_KEY="sk_""test_$(fill "$ALNUM" 24)"

# The rows of the ticket's table, in its order.
line_case "line_key_alone"                    fail "aws access key id" "value: $AWS_KEY"
line_case "line_key_then_for_example"         fail "aws access key id" "value: $AWS_KEY for example"
line_case "line_three_dots_then_key"          fail "aws access key id" "value: ... $AWS_KEY"
line_case "line_placeholder_in_variable_name" fail "secret-shaped assignment" "YOUR_API""_KEY=$(fill "$ALNUM" 24)"
line_case "line_key_beside_presigned_mention" fail "npm token" "X-Amz-Signature: see docs, value: $NPM_KEY"
line_case "line_key_beside_json_id"           fail "npm token" "{\"id\": \"abc123\", \"value\": \"$NPM_KEY\"}"
line_case "line_placeholder_value"            pass "" "API_SERVICE_KEY=replace-with-at-least-32-random-characters"

# Two matches of ONE detector: the first is a placeholder, the second is not.
line_case "line_two_keys_first_placeholder"   fail "npm token" "npm""_EXAMPLE$(fill "$ALNUM" 29) $NPM_KEY"
# The ignored value is itself the name of the next assignment, so the look at
# the rest of the line has to start inside the ignored match.
line_case "line_placeholder_value_names_next" fail "secret-shaped assignment" "FIRST_API""_KEY=SOME_PLACEHOLDER_LONG_API""_TOKEN=$(fill "$ALNUM" 24)"

# Each narrower exemption still holds for its own match, and only for that one.
line_case "line_presigned_aws_key_exempt"     pass "" "https://bucket.invalid/o?X-Amz-Credential=$AWS_KEY%2F20260101"
line_case "line_sample_key_beside_real_shape" fail "stripe test secret key" "$STRIPE_DOC_KEY $STRIPE_TEST_KEY"
line_case "line_resend_key_beside_json_id"    fail "resend key" "{\"id\": \"$RESEND_KEY\", \"value\": \"$RESEND_KEY\"}"
line_case "line_resend_shape_inside_json_id"  pass "" "{\"object\": \"refund\", \"id\": \"$RESEND_KEY\"}"
line_case "line_other_key_inside_json_id"     fail "npm token" "{\"id\": \"$NPM_KEY\"}"

# GTM-12351: an AWS key id is ignored only where the X-Amz-Credential value
# starts. The `=` form is line_presigned_aws_key_exempt above. In the "later"
# cases the key follows a "/": the detector never matches right after %2F, so a
# case written that way could not fail.
AWS_KEY_2="AS""IA$(fill "M4VT8J" 16)"
line_case "line_credential_json_form"         pass "" "{\"X-Amz-Credential\": \"$AWS_KEY/20260101/us-east-1/s3/aws4_request\"}"
line_case "line_credential_bare_colon"        pass "" "X-Amz-Credential:$AWS_KEY/20260101"
line_case "line_credential_two_links"         pass "" "https://bucket.invalid/a?X-Amz-Credential=$AWS_KEY%2F20260101 https://bucket.invalid/b?X-Amz-Credential=$AWS_KEY_2%2F20260101"
line_case "line_credential_key_later"         fail "aws access key id" "https://bucket.invalid/o?X-Amz-Credential=team/$AWS_KEY/20260101"
line_case "line_credential_key_later_json"    fail "aws access key id" "{\"X-Amz-Credential\": \"team/$AWS_KEY/20260101\"}"
line_case "line_credential_second_key_later"  fail "aws access key id" "https://bucket.invalid/o?X-Amz-Credential=$AWS_KEY/$AWS_KEY_2/20260101"
line_case "line_credential_key_before_link"   fail "aws access key id" "$AWS_KEY https://bucket.invalid/o?X-Amz-Credential=team%2F20260101"
line_case "line_credential_key_after_link"    fail "aws access key id" "https://bucket.invalid/o?X-Amz-Credential=$AWS_KEY%2F20260101 value: $AWS_KEY_2"
line_case "line_signature_only_key"           fail "aws access key id" "https://bucket.invalid/o?X-Amz-Signature=0a1b2c3d&k=$AWS_KEY"
line_case "line_signature_value_key"          fail "aws access key id" "X-Amz-Signature=$AWS_KEY"
# One separator only: an equals sign and then a quote is not the start of the value.
line_case "line_credential_equals_quote"      fail "aws access key id" "X-Amz-Credential=\"$AWS_KEY/20260101\""

echo
echo "== GTM-13191: password constants, typed passwords, passwords in prose =="

# Every value is made up and joined at run time, and none holds a PLACEHOLDER
# term. They are short, so the older 20-character assignment detector cannot be
# the one that fires. MARK is the marker the transcript redactor leaves behind.
BT="$(printf '\140')"
PW="Qw7v""Tr9kLm2"
PW_2="Hn4b""Xc8dZs6"
PW_WORD="Qwzv""TrpkLmd"
PW_FAKE="Qw7v""FAKE9kLm2"
MARK="[REDACTED:resend key]"
ASSIGN="credential assignment"
TYPED="credential typed into a field"
PROSE="credential in prose"

# Rule 1. Flagged: every form of the name and of the quotes.
line_case "assign_constant"                fail "$ASSIGN" "const PASSWORD = \"$PW\";"
line_case "assign_passwd"                  fail "$ASSIGN" "PASSWD='$PW'"
line_case "assign_passphrase"              fail "$ASSIGN" "PASSPHRASE: \"$PW\""
line_case "assign_prefixed_name"           fail "$ASSIGN" "export E2E_2_PASSWORD=\"$PW\""
line_case "assign_with_a_type"             fail "$ASSIGN" "const PASSWORD: string = \"$PW\";"
line_case "assign_with_a_generic_type"     fail "$ASSIGN" "PASSWORD: Final[str | None] = \"$PW\""
line_case "assign_quoted_json_name"        fail "$ASSIGN" "{\"E2E_PASSWORD\": \"$PW\"}"
line_case "assign_quoted_dict_name"        fail "$ASSIGN" "creds = {'PASSWORD': '$PW'}"
line_case "assign_os_environ"              fail "$ASSIGN" "os.environ[\"X_PASSWORD\"] = \"$PW\""
# Letters only: a backticked value with a digit is reported by the prose rule, and
# a line gets one label.
line_case "assign_backtick_value"          fail "$ASSIGN" "const PASSWORD = ${BT}$PW_WORD${BT};"
line_case "assign_backtick_name_and_value" fail "$ASSIGN" "${BT}DB_PASSWORD${BT}: ${BT}$PW${BT}"
line_case "assign_one_character"           fail "$ASSIGN" "PASSWORD = \"q\""
line_case "assign_200_characters"          fail "$ASSIGN" "PASSWORD = \"$(fill "$ALNUM" 200)\""
line_case "assign_201_characters"          pass ""        "PASSWORD = \"$(fill "$ALNUM" 201)\""
line_case "assign_other_quote_in_value"    fail "$ASSIGN" "PASSWORD = \"it's$PW\""
# A placeholder word outside the value excuses nothing.
line_case "assign_placeholder_in_name"     fail "$ASSIGN" "FAKE_PASSWORD = \"$PW\""
line_case "assign_placeholder_in_type"     fail "$ASSIGN" "PASSWORD: SampleType = \"$PW\""
line_case "assign_placeholder_after"       fail "$ASSIGN" "PASSWORD = \"$PW\"  # for example"
line_case "assign_placeholder_then_real"   fail "$ASSIGN" "PASSWORD = \"$PW_FAKE\"; ADMIN_PASSWORD = \"$PW\""
# Not flagged.
line_case "assign_placeholder_value"       pass "" "PASSWORD = \"$PW_FAKE\""
line_case "assign_lowercase_name"          pass "" "password = \"$PW\""
line_case "assign_mixed_case_name"         pass "" "const dbPassword = \"$PW\";"
line_case "assign_lowercase_glued_prefix"  pass "" "dbPASSWORD = \"$PW\""
line_case "assign_longer_name"             pass "" "PASSWORD_FIELD = \"$PW\""
line_case "assign_empty"                   pass "" "PASSWORD = \"\""
line_case "assign_marker_only"             pass "" "PASSWORD = \"$MARK\""
line_case "assign_angle_bracket"           pass "" "PASSWORD = \"<$PW\""
line_case "assign_double_brace"            pass "" "PASSWORD: \"{{ $PW }}\""
line_case "assign_brace_percent"           pass "" "PASSWORD: \"{% $PW %}\""
line_case "assign_op_reference"            pass "" "PASSWORD=\"op://vault/item/$PW\""
line_case "assign_shell_name"              pass "" "PASSWORD=\"\$$PW\""
line_case "assign_shell_brace"             pass "" "PASSWORD=\"\${$PW}\""
line_case "assign_shell_command"           pass "" "PASSWORD=\"\$(get $PW)\""
line_case "assign_environment_read"        pass "" "PASSWORD = os.environ[\"X_PASSWORD\"]"
line_case "assign_double_equals"           pass "" "if PASSWORD == \"$PW\":"
line_case "assign_triple_equals"           pass "" "if (PASSWORD === \"$PW\") {"
line_case "assign_own_name"                pass "" "{ PASSWORD: \"PASSWORD\" }"
line_case "assign_own_prefixed_name"       pass "" "{\"E2E_PASSWORD\": \"E2E_PASSWORD\"}"
line_case "assign_name_then_next_line"     pass "" "$(printf 'PASSWORD =\n"%s"' "$PW")"

# Rule 2.
line_case "typed_type"                     fail "$TYPED" "await page.type('input[type=\"password\"]', \"$PW\");"
line_case "typed_fill"                     fail "$TYPED" "await page.fill(\"#password\", '$PW')"
line_case "typed_passwd_any_case"          fail "$TYPED" "page.fill('#userPassWd', '$PW')"
line_case "typed_backticks"                fail "$TYPED" "page.fill(${BT}#password${BT}, ${BT}$PW_WORD${BT})"
line_case "typed_placeholder_in_selector"  fail "$TYPED" "page.fill('input[placeholder=\"Password\"]', '$PW')"
line_case "typed_placeholder_after"        fail "$TYPED" "page.fill('#password', '$PW') // for example"
line_case "typed_placeholder_value"        pass "" "page.fill('#password', '$PW_FAKE')"
line_case "typed_other_field"              pass "" "page.fill('#username', '$PW')"
line_case "typed_empty"                    pass "" "page.fill('#password', '')"
line_case "typed_marker_only"              pass "" "page.fill('#password', '$MARK')"
line_case "typed_angle_bracket"            pass "" "page.fill('#password', '<$PW')"
line_case "typed_double_brace"             pass "" "page.fill('#password', '{{ $PW }}')"
line_case "typed_brace_percent"            pass "" "page.fill('#password', '{% $PW %}')"
line_case "typed_op_reference"             pass "" "page.fill('#password', 'op://vault/item/$PW')"
line_case "typed_shell_name"               pass "" "page.fill('#password', '\$$PW')"
line_case "typed_shell_brace"              pass "" "page.fill('#password', ${BT}\${$PW}${BT})"
line_case "typed_shell_command"            pass "" "page.fill('#password', '\$(get $PW)')"
line_case "typed_environment_read"         pass "" "page.fill('#password', os.environ[\"X_PASSWORD\"])"
line_case "typed_selector_then_next_line"  pass "" "$(printf "page.fill('#password',\n'%s')" "$PW")"

# Rule 3.
line_case "prose_direct"                   fail "$PROSE" "The password is ${BT}$PW${BT}."
line_case "prose_uppercase_word"           fail "$PROSE" "PASSWORD: ${BT}$PW${BT}"
line_case "prose_passwd"                   fail "$PROSE" "passwd ${BT}$PW${BT}"
line_case "prose_passphrase"               fail "$PROSE" "Passphrase ${BT}$PW${BT}"
line_case "prose_passcode"                 fail "$PROSE" "passcode ${BT}$PW${BT}"
line_case "prose_item_in_between"          fail "$PROSE" "The password for ${BT}admin@site.invalid${BT} is ${BT}$PW${BT}."
line_case "prose_after_120_characters"     fail "$PROSE" "password$(fill " ab" 120)${BT}$PW${BT}"
line_case "prose_after_121_characters"     pass ""       "password$(fill " ab" 121)${BT}$PW${BT}"
line_case "prose_64_characters"            fail "$PROSE" "password ${BT}$(fill "$ALNUM" 64)${BT}"
line_case "prose_65_characters"            pass ""       "password ${BT}$(fill "$ALNUM" 65)${BT}"
line_case "prose_6_characters"             fail "$PROSE" "password ${BT}${PW:0:6}${BT}"
line_case "prose_5_characters"             pass ""       "password ${BT}${PW:0:5}${BT}"
line_case "prose_placeholder_in_between"   fail "$PROSE" "The password, for example, is ${BT}$PW${BT}."
line_case "prose_placeholder_then_real"    fail "$PROSE" "password ${BT}$PW_FAKE${BT} or ${BT}$PW${BT}"
line_case "prose_real_then_placeholder"    fail "$PROSE" "password ${BT}$PW${BT} or ${BT}$PW_FAKE${BT}"
# The real value is past 120 characters from the word, but not from the
# placeholder before it, so only a run that goes on can reach it.
line_case "prose_real_far_from_the_word"   fail "$PROSE" "password$(fill " ab" 110)${BT}$PW_FAKE${BT}$(fill " ab" 110)${BT}$PW${BT}"
line_case "prose_run_ends_then_new_word"   fail "$PROSE" "password ${BT}$PW_FAKE${BT} { x } password ${BT}$PW${BT}"
# A path between the word and the value is neither a value nor an excuse.
line_case "prose_placeholder_path_between" fail "$PROSE" "password in ${BT}docs/example1.md${BT} is ${BT}$PW${BT}"
line_case "prose_sample_key_beside_real"   fail "$PROSE" "password ${BT}${STRIPE_DOC_KEY}${BT} or ${BT}$PW${BT}"
line_case "prose_placeholder_value"        pass "" "password ${BT}$PW_FAKE${BT}"
line_case "prose_two_placeholders"         pass "" "password ${BT}$PW_FAKE${BT} or ${BT}x${PW_FAKE}${BT}"
line_case "prose_path"                     pass "" "The password is in ${BT}docs/setup2/readme${BT}."
line_case "prose_file_name"                pass "" "The password is in ${BT}setup2.txt${BT}."
line_case "prose_no_digit"                 pass "" "The password is ${BT}abcdefghij${BT}."
line_case "prose_no_letter"                pass "" "The password is ${BT}82736455${BT}."
line_case "prose_double_quotes"            pass "" "The password is \"$PW\"."
line_case "prose_brace_in_between"         pass "" "password { x } ${BT}$PW${BT}"
line_case "prose_longer_word"              pass "" "passwords ${BT}$PW${BT}, password_hint ${BT}$PW${BT}"
line_case "prose_value_on_next_line"       pass "" "$(printf 'The password is\n%s%s%s' "$BT" "$PW" "$BT")"

# GTM-13442. A value that ends in a backslash runs on to the next quote mark of
# its own kind, so words after the real value land inside it. Only what comes
# before the first such quote mark, escaped or not, may excuse the match.
line_case "assign_word_after_single"       fail "$ASSIGN" "PASSWORD='$PW\\'  # sample, isn't live"
line_case "assign_word_after_double"       fail "$ASSIGN" "PASSWORD=\"$PW\\\"  # sample, not \"live"
line_case "assign_word_after_backtick"     fail "$ASSIGN" "PASSWORD=${BT}$PW_WORD\\${BT}  # sample, not ${BT}live"
line_case "assign_key_after_single"        fail "$ASSIGN" "PASSWORD='$PW\\'  # $STRIPE_DOC_KEY isn't live"
line_case "assign_key_after_double"        fail "$ASSIGN" "PASSWORD=\"$PW\\\"  # $STRIPE_DOC_KEY not \"live"
line_case "assign_key_after_backtick"      fail "$ASSIGN" "PASSWORD=${BT}$PW_WORD\\${BT}  # $STRIPE_DOC_KEY not ${BT}live"
line_case "typed_word_after_single"        fail "$TYPED" "page.fill('#password', '$PW\\'); // sample, isn't live"
line_case "typed_word_after_double"        fail "$TYPED" "page.fill('#password', \"$PW\\\"); // sample, not \"live"
line_case "typed_word_after_backtick"      fail "$TYPED" "page.fill('#password', ${BT}$PW_WORD\\${BT}); // sample, not ${BT}live"
line_case "typed_key_after_single"         fail "$TYPED" "page.fill('#password', '$PW\\'); // $STRIPE_DOC_KEY isn't live"
line_case "typed_key_after_double"         fail "$TYPED" "page.fill('#password', \"$PW\\\"); // $STRIPE_DOC_KEY not \"live"
line_case "typed_key_after_backtick"       fail "$TYPED" "page.fill('#password', ${BT}$PW_WORD\\${BT}); // $STRIPE_DOC_KEY not ${BT}live"
# GTM-13450. The excusing word sits between two escaped quote marks, so only a cut
# at the first one flags the line.
line_case "assign_word_between_escaped"    fail "$ASSIGN" "PASSWORD='$PW\\'  # sample \\' isn't live"
line_case "typed_word_between_escaped"     fail "$TYPED" "page.fill('#password', '$PW\\'); // sample \\' isn't live"
# The accepted cost: a made-up value needs its FAKE before an escaped quote.
line_case "assign_fake_after_escaped"      fail "$ASSIGN" "PASSWORD='$PW\\'$PW_FAKE'"
line_case "typed_fake_after_escaped"       fail "$TYPED" "page.fill('#password', '$PW\\'$PW_FAKE')"
# Still ignored: the excuse comes first, or the quote mark is of another kind.
line_case "assign_fake_before_escaped"     pass "" "PASSWORD='$PW_FAKE\\'$PW'"
line_case "typed_fake_before_escaped"      pass "" "page.fill('#password', '$PW_FAKE\\'$PW')"
line_case "assign_key_before_escaped"      pass "" "PASSWORD='$STRIPE_DOC_KEY\\'$PW'"
line_case "typed_key_before_escaped"       pass "" "page.fill('#password', '$STRIPE_DOC_KEY\\'$PW')"
line_case "assign_fake_after_other_quote"  pass "" "PASSWORD=\"it's$PW_FAKE\""
line_case "typed_fake_after_other_quote"   pass "" "page.fill('#password', \"it's$PW_FAKE\")"
line_case "assign_fake_after_other_escaped" pass "" "PASSWORD=\"it\\'s$PW_FAKE\""
line_case "typed_fake_after_other_escaped" pass "" "page.fill('#password', \"it\\'s$PW_FAKE\")"

# A finding names the file, the line and the label, and never the value.
# hidden_case <name> <label> <line>
hidden_case() {
  local d out rc=0 why=""
  d="$(new_repo)"
  stage_file "$d" "src/line.txt" "$3"
  out="$(cd "$d" && bash "$GATE" --staged 2>&1)" || rc=$?
  rm -rf "$d"
  [ "$rc" -eq 1 ] || why="expected exit 1 got $rc"
  printf '%s\n' "$out" | grep -qxF -- "   src/line.txt:1  $2" || why="${why:-no exact finding line}"
  case "$out" in
    *"$PW"*|*"$PW_2"*) why="the output holds the value" ;;
  esac
  if [ -z "$why" ]; then
    printf '  ok    %-42s %s\n' "$1" "file, line and label only"
    pass_count=$((pass_count + 1))
  else
    printf '  FAIL  %-42s %s\n' "$1" "$why"
    fail_count=$((fail_count + 1))
  fi
}
hidden_case "assign_value_is_not_printed" "$ASSIGN" "PASSWORD = \"$PW\""
hidden_case "typed_value_is_not_printed"  "$TYPED"  "page.fill('#password', '$PW')"
hidden_case "prose_value_is_not_printed"  "$PROSE"  "password ${BT}$PW${BT} or ${BT}$PW_2${BT}"

echo
echo "== GTM-13191: the same rules, tested on the compiled patterns themselves =="

# The scan reads one line at a time and ignores any value holding REDACTED, so it
# cannot show whether a skip or a line break is handled by the PATTERN or by the
# script around it. A copy of the list elsewhere takes only the patterns and reads
# whole strings, so each such case is asserted here on the lifted list.
# The output goes to a file: bash 3.2 misreads quotes in a heredoc inside $( ).
PAT_OUT="$(mktemp)"
python3 - "$GATE" > "$PAT_OUT" 2>&1 <<'PY'
import ast, re, sys

src = open(sys.argv[1]).read()
start = src.index("\nPATTERNS = [") + 1
block = src[start:src.index("\n]\n", start) + 2]
ns = {"re": re}
exec(block, ns)
patterns = ns["PATTERNS"]
rules = dict(patterns)
ASSIGN, TYPED = "credential assignment", "credential typed into a field"
PROSE = "credential in prose"
BT = chr(96)
PW = "Qw7v" + "Tr9kLm2"
PW_2 = "Hn4b" + "Xc8dZs6"
MARK = "[REDACTED:" + "resend key]"

def report(name, ok, detail=""):
    print("  {}  {:<42} {}".format("ok  " if ok else "FAIL", name, detail))

def case(name, label, text, want, value=None):
    """want: does the pattern match? value: what its value group must hold."""
    rx = rules.get(label)
    if rx is None:
        return report(name, False, "no rule named " + label)
    m = rx.search(text)
    if bool(m) != want:
        return report(name, False, "matched" if m else "did not match")
    if value is not None and m.group("value") != value:
        return report(name, False, "the value group is wrong")
    report(name, True, "matched" if m else "not matched")

# The list itself.
last = [label for label, _ in patterns][-3:]
report("pattern_last_three_in_order", last == [PROSE, ASSIGN, TYPED], str(last))
entries = ast.parse(block).body[0].value.elts[-3:]
plain = all(isinstance(e.elts[1], ast.Call) and not e.elts[1].keywords
            and [type(a) for a in e.elts[1].args] == [ast.Constant] for e in entries)
report("pattern_one_string_no_flags",
       last == [PROSE, ASSIGN, TYPED] and plain
       and all(rules[label].flags == re.compile("").flags for label in last))
report("pattern_labels_hold_no_trigger_word",
       last == [PROSE, ASSIGN, TYPED]
       and not any(re.search("(?i)password|passwd|passphrase|passcode", label) for label in last))

# "Neither rule 1 nor rule 2 matches", each case on both rules.
heads = ((ASSIGN, "assign", "PASSWORD = ", ""),
         (TYPED, "typed", "page.fill('#password', ", ")"))
for label, tag, head, tail in heads:
    for qname, q in (("double", '"'), ("single", "'"), ("backtick", BT)):
        def lit(value):
            return head + q + value + q + tail
        name = "pattern_{}_{}_".format(tag, qname)
        case(name + "real", label, lit(PW), True, PW)
        case(name + "empty", label, lit(""), False)
        case(name + "marker_alone", label, lit(MARK), False)
        case(name + "marker_then_value", label, lit(MARK + PW), True, MARK + PW)
        case(name + "value_then_marker", label, lit(PW + MARK), True, PW + MARK)
        case(name + "two_markers", label, lit(MARK + MARK), True)
        for what, begin in (("angle", "<"), ("double_brace", "{{"), ("brace_percent", "{%"),
                            ("op_reference", "op://"), ("shell_name", "$X"),
                            ("shell_brace", "${"), ("shell_command", "$(")):
            case(name + what, label, lit(begin + PW), False)
        case(name + "escaped_quote", label, lit(PW + "\\" + q + PW_2), True, PW + "\\" + q + PW_2)
        case(name + "ends_in_backslash", label, lit(PW + "\\"), True, PW + "\\")
case("pattern_assign_environment_read", ASSIGN, 'PASSWORD = os.environ["X_PASSWORD"]', False)
case("pattern_typed_environment_read", TYPED, "page.fill('#password', os.environ[\"X_PASSWORD\"])", False)
case("pattern_assign_comparison", ASSIGN, 'PASSWORD == "{0}" or PASSWORD === "{0}"'.format(PW), False)
case("pattern_assign_not_equal", ASSIGN, 'PASSWORD != "{}"'.format(PW), False)
case("pattern_assign_longer_name", ASSIGN, 'PASSWORD_FIELD = "{}"'.format(PW), False)
case("pattern_assign_lowercase", ASSIGN, 'password = "{}"'.format(PW), False)
case("pattern_assign_own_name", ASSIGN, '{ PASSWORD: "PASSWORD" }', False)
case("pattern_assign_own_prefixed_name", ASSIGN, '"E2E_PASSWORD": "E2E_PASSWORD"', False)
case("pattern_assign_own_name_plus_text", ASSIGN, 'PASSWORD = "PASSWORD{}"'.format(PW), True)
case("pattern_assign_type_before_value", ASSIGN, 'PASSWORD: string = "{}"'.format(PW), True, PW)
case("pattern_typed_value_is_second", TYPED, "page.type('#password', '{}')".format(PW), True, PW)

# No match crosses a line break, at any place where the rule allows a gap.
for bname, brk in (("lf", "\n"), ("crlf", "\r\n"), ("cr", "\r")):
    for i, text in enumerate((
            'PASSWORD{b}= "{v}"', 'PASSWORD ={b}"{v}"', '"PASSWORD"{b}: "{v}"', 'PASSWORD:{b}str = "{v}"',
            'PASSWORD: str{b}= "{v}"', 'os.environ["PASSWORD"{b}] = "{v}"', 'PASSWORD = "{v}{b}{v}"')):
        case("pattern_assign_break_{}_{}".format(bname, i), ASSIGN, text.format(b=brk, v=PW), False)
    for i, text in enumerate((
            "page.fill({b}'#password', '{v}')", "page.fill('#password'{b}, '{v}')",
            "page.fill('#password',{b}'{v}')", "page.fill('#a{b}password', '{v}')",
            "page.fill('#password{b}a', '{v}')", "page.fill('#password', '{v}{b}{v}')")):
        case("pattern_typed_break_{}_{}".format(bname, i), TYPED, text.format(b=brk, v=PW), False)
    case("pattern_prose_break_" + bname, PROSE, "password{0}{1}{2}{1}".format(brk, BT, PW), False)

# Every character the prose value may not hold, each in an otherwise good value.
for ch in " \t\"'/\\:.=,;$()[]{}<>":
    case("pattern_prose_refuses_ord_{}".format(ord(ch)), PROSE,
         "password {0}Qw7v{1}Tr9kLm2{0}".format(BT, ch), False)

# One match covers the whole run, however many values it holds.
run = "password {0}{1}{0} then {0}{2}{0} and {0}{1}{0}".format(BT, PW, PW_2)
m = rules[PROSE].search(run) if PROSE in rules else None
report("pattern_prose_one_match_for_the_run", bool(m) and m.end() == len(run))

# The script splits a run into its values with PROSE_VALUE, which has to stay the
# same text as the value inside the rule.
at = src.find("\nPROSE_VALUE = re.compile(")
if at >= 0:
    exec(src[at:src.index("\n\n", at)], ns)
report("prose_value_is_the_rule_s_own_text",
       at >= 0 and PROSE in rules and ns["PROSE_VALUE"].pattern in rules[PROSE].pattern)

# Replace every match with its marker, rule by rule, then look again: nothing may
# match a second time and no value may be left. This is what the order is for.
LONG = ("SyNtHeTiC0q" * 6)[:56]
for name, text, values in (
        ("two_values", "password {0}{1}{0} or {0}{2}{0}".format(BT, PW, PW_2), (PW, PW_2)),
        ("value_then_item_id", "password {0}{1}{0} in item {0}{2}{0}".format(BT, PW, "a1b2" * 6), (PW, "a1b2")),
        ("long_then_90_later", "password {0}{1}{0}{3}{0}{2}{0}".format(BT, LONG, PW, " ab" * 30), (LONG, PW)),
        ("assign_then_prose", 'PASSWORD = "{1}"; run {0}{2}{0}'.format(BT, PW, PW_2), (PW, PW_2)),
        ("typed_then_prose", "page.fill('#password', '{1}'); run {0}{2}{0}".format(BT, PW, PW_2), (PW, PW_2)),
        ("marker_and_tail", 'PASSWORD = "{}{}"'.format(MARK, PW), (PW,)),
        ("typed_marker_and_tail", "page.fill('#password', '{}{}')".format(MARK, PW), (PW,))):
    out = text
    for label, rx in patterns:
        out = rx.sub("[REDACTED:" + label + "]", out)
    again = [label for label, rx in patterns if rx.search(out)]
    left = [v for v in values if v in out]
    report("replaced_in_full_" + name, not again and not left,
           "matches again: {}, values left: {}".format(len(again), len(left)))
PY
pat_rc=$?
cat "$PAT_OUT"
pat_ok="$(grep -c '^  ok  ' "$PAT_OUT")"
pat_bad="$(grep -c '^  FAIL' "$PAT_OUT")"
rm -f "$PAT_OUT"
pass_count=$((pass_count + pat_ok))
fail_count=$((fail_count + pat_bad))
if [ "$pat_rc" -ne 0 ]; then
  printf '  FAIL  %-42s exit %s\n' "pattern_block_ran_to_its_end" "$pat_rc"
  fail_count=$((fail_count + 1))
fi

echo
echo "== GTM-12302: a path the scan cannot open fails it, in every mode =="

# check_modes <name> <expect> <setup fn> <read> <total> <fragment...>
# runs one scenario in staged, diff and audit mode. <setup fn> gets the repo and
# stages the change; for diff and audit the change is then committed. It may set
# BASE_REF (default: the baseline commit) and AUDIT_EXTRA, the tracked files that
# only audit sees (default: 1, src/keep.js). The fragments must all appear in the
# output, in order, with @R and @T replaced by the mode's read and total counts.
# A refusal must also end with its one Coverage line.
check_modes() {
  local name="$1" expect="$2" setup="$3" read_n="$4" total_n="$5" mode
  shift 5
  for mode in staged diff audit; do
    mode_case "${name}_${mode}" "$expect" "$setup" "$read_n" "$total_n" "$mode" "$@"
  done
}

mode_case() {
  local name="$1" expect="$2" setup="$3" r="$4" t="$5" mode="$6" d out rc=0 got rest frag why=""
  shift 6
  d="$(new_repo)"
  BASE_REF="$(git -C "$d" rev-parse HEAD)"
  AUDIT_EXTRA=1
  "$setup" "$d"
  if [ "$mode" != "staged" ]; then
    git -C "$d" commit -qm change >/dev/null 2>&1
  fi
  case "$mode" in
    staged) out="$(cd "$d" && bash "$GATE" --staged 2>&1)" || rc=$? ;;
    diff)   out="$(cd "$d" && bash "$GATE" --base "$BASE_REF" 2>&1)" || rc=$? ;;
    audit)  out="$(cd "$d" && bash "$GATE" --audit 2>&1)" || rc=$?
            r=$((r + AUDIT_EXTRA)); t=$((t + AUDIT_EXTRA)) ;;
  esac
  rm -rf "$d"
  got="pass"
  [ "$rc" -ne 0 ] && got="fail"
  [ "$got" = "$expect" ] || why="expected $expect got $got"
  rest="$out"
  for frag in "$@"; do
    frag="${frag//@R/$r}"
    frag="${frag//@T/$t}"
    case "$rest" in
      *"$frag"*) rest="${rest#*"$frag"}" ;;
      *) [ -n "$why" ] || why="missing or out of order: $frag" ;;
    esac
  done
  case "$out" in
    *WARNING*) [ -n "$why" ] || why="checked plus skipped does not equal the total" ;;
  esac
  if [ "$expect" = "fail" ] && [ -z "$why" ]; then
    [ "$(printf '%s\n' "$out" | grep -c 'Coverage:')" -eq 1 ] || why="Coverage is not printed exactly once"
    case "$(printf '%s\n' "$out" | tail -n 1)" in
      "   Coverage: $r of $t path(s) in scope were read.") ;;
      *) why="the last line is not Coverage: $r of $t" ;;
    esac
  fi
  if [ -n "$why" ]; then
    printf '  FAIL  %-42s %s\n' "$name" "$why"
    printf '%s\n' "$out" | sed 's/^/          /'
    fail_count=$((fail_count + 1))
    return
  fi
  printf '  ok    %-42s expected %-4s got %s\n' "$name" "$expect" "$got"
  pass_count=$((pass_count + 1))
}

# unreadable_block <printed path>: the exact message for one unreadable path.
unreadable_block() {
  printf '>> SECRET SCAN FAILED. 1 path(s) could not be read, so the scan is incomplete.\n   could not read: %s\n   Coverage: ' "$1"
}

ACCENTED="src/caf$(printf '\303\251').js"
setup_accented() { stage_file "$1" "$ACCENTED" "value: $AWS_KEY"; }
check_modes "accented_name_is_read" fail setup_accented 1 1 "   $ACCENTED:1  aws access key id"

# The same name where neither the locale nor Python's output is UTF-8.
LC_ALL=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 PYTHONIOENCODING=ascii \
  check_modes "accented_name_ascii_locale" fail setup_accented 1 1 "   $ACCENTED:1  aws access key id"

# Git still quotes a name holding a quote mark. It fails whatever its type or
# folder, so neither the .png rule nor the node_modules rule may absorb it.
setup_quoted() { stage_file "$1" 'src/quo"te.js' "ordinary work"; }
check_modes "quoted_name_fails" fail setup_quoted 0 1 "$(unreadable_block '"src/quo\"te.js"')"
setup_quoted_png() { stage_file "$1" 'src/quo"te.png' "not really a png"; }
check_modes "quoted_png_fails" fail setup_quoted_png 0 1 "$(unreadable_block '"src/quo\"te.png"')"
setup_quoted_dep() { stage_file "$1" 'node_modules/quo"te.js' "ordinary work"; }
check_modes "quoted_node_modules_fails" fail setup_quoted_dep 0 1 "$(unreadable_block '"node_modules/quo\"te.js"')"
# Nested, the folder rule WOULD match the printed form, so this pins the order.
setup_quoted_nested() { stage_file "$1" 'pkg/node_modules/quo"te.js' "ordinary work"; }
check_modes "quoted_nested_node_modules_fails" fail setup_quoted_nested 0 1 "$(unreadable_block '"pkg/node_modules/quo\"te.js"')"

# ...unless the allowlist holds the exact printed form.
setup_quoted_allowed() {
  commit_file "$1" ".secret-scan-allow" '"src/quo\"te.js"  # reviewed'
  BASE_REF="$(git -C "$1" rev-parse HEAD)"
  AUDIT_EXTRA=2
  stage_file "$1" 'src/quo"te.js' "ordinary work"
}
check_modes "quoted_name_allowlisted" pass setup_quoted_allowed 0 1 "@R of @T path(s) checked" "skipped: 1 allowlisted in .secret-scan-allow"

# Two unreadable paths: the count and one line for each.
setup_two_quoted() { setup_quoted "$1"; setup_quoted_png "$1"; }
check_modes "two_unreadable_paths" fail setup_two_quoted 0 2 \
  '>> SECRET SCAN FAILED. 2 path(s) could not be read, so the scan is incomplete.
   could not read: "src/quo\"te.js"
   could not read: "src/quo\"te.png"
   Coverage: '

# A finding and an unreadable path: today's findings block first, then the
# unreadable block, then the one Coverage line.
setup_both() { setup_quoted "$1"; stage_file "$1" "src/leak.js" "value: $AWS_KEY"; }
check_modes "finding_and_unreadable" fail setup_both 1 2 \
  ">> SECRET SCAN FAILED. A live credential would become tracked content." \
  "   src/leak.js:1  aws access key id" \
  "git commit --no-verify" \
  "$(unreadable_block '"src/quo\"te.js"')"

# A name that is not valid UTF-8, put straight into the index because macOS
# refuses to create one on disk. In staged mode its content IS readable there,
# so it is the name alone that fails.
setup_not_utf8() {
  local oid
  oid="$(printf 'ordinary work\n' | git -C "$1" hash-object -w --stdin)"
  printf '100644 %s 0\tsrc/bad\377name.js\n' "$oid" | git -C "$1" update-index --index-info
}
check_modes "name_not_utf8_fails" fail setup_not_utf8 0 1 "$(unreadable_block 'src/bad\xffname.js')"

# Names that used to slip through: one made only of a space, and one git reads
# as "stage 0 of src/keep.js" when it is asked for ":<path>".
setup_space_name() { stage_file "$1" " " "value: $AWS_KEY"; }
check_modes "space_only_name_is_read" fail setup_space_name 1 1 "    :1  aws access key id"
setup_stage_like_name() { stage_file "$1" "0:src/keep.js" "value: $AWS_KEY"; }
check_modes "stage_like_name_is_read" fail setup_stage_like_name 1 1 "   0:src/keep.js:1  aws access key id"

# A tracked file deleted on disk but not in git.
d="$(new_repo)"
commit_file "$d" "src/gone.js" "ordinary work"
rm -f "$d/src/gone.js"
run_check "audit_deleted_on_disk_fails" fail "$d" "   could not read: src/gone.js" --audit

# The three kinds that must NOT fail.
setup_empty() { : > "$1/src/empty.txt"; git -C "$1" add -A >/dev/null 2>&1; }
check_modes "empty_file_is_a_named_skip" pass setup_empty 0 1 "@R of @T path(s) checked" "skipped: 1 no readable content"

setup_dangling() { ln -s no-such-target "$1/src/link"; git -C "$1" add -A >/dev/null 2>&1; }
check_modes "symlink_to_missing_target" pass setup_dangling 1 1 "@R of @T path(s) checked"
# The link text is what git stores, so a key in it is a finding...
setup_link_key() { ln -s "$AWS_KEY" "$1/src/link"; git -C "$1" add -A >/dev/null 2>&1; }
check_modes "symlink_text_is_scanned" fail setup_link_key 1 1 "   src/link:1  aws access key id"
# ...and a key in the file it points at is not this path's content.
setup_link_followed() {
  printf 'value: %s\n' "$AWS_KEY" > "$1/.git/outside.txt"
  ln -s ../.git/outside.txt "$1/src/link"
  git -C "$1" add -A >/dev/null 2>&1
}
check_modes "symlink_is_not_followed" pass setup_link_followed 1 1 "@R of @T path(s) checked"

# A submodule entry naming a commit that IS in the local repository, where a
# plain read of it succeeds, and one naming a commit that is not.
setup_submodule() {
  mkdir -p "$1/sub"
  git -C "$1" update-index --add --cacheinfo "160000,$(git -C "$1" rev-parse HEAD),sub"
}
check_modes "submodule_is_a_named_skip" pass setup_submodule 0 1 "@R of @T path(s) checked" "skipped: 1 submodule"
setup_submodule_absent() {
  mkdir -p "$1/sub"
  git -C "$1" update-index --add --cacheinfo "160000,$(fill 0a1b2c3d 40),sub"
}
check_modes "submodule_commit_not_local" pass setup_submodule_absent 0 1 "@R of @T path(s) checked" "skipped: 1 submodule"

echo
echo "== a clean commit passes, which is the whole point of the counterweight =="

d="$(new_repo)"
stage_file "$d" "src/feature.js" "export const add = (a, b) => a + b;"
stage_file "$d" "vendor/acme-docs/README.md" "How to call the Acme API."
check "ordinary_clean_commit" pass "$d" "2 of 2 path(s) checked"

echo
echo "════════════════════════════════════════"
echo "  ${pass_count} passed, ${fail_count} failed"
echo "════════════════════════════════════════"
[ "$fail_count" -eq 0 ] || exit 1
