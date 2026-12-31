#!/usr/bin/env bash
#
# secret_scan_gate.sh: refuse to let a live credential become tracked content.
#
# WHY THIS EXISTS
#
# On 2026-08-06 and 08-07 the same mechanism leaked credentials into
# GTMify/gtmify-config three separate times, and a gate reported success every
# time:
#
#   1. 354 Claude Code memory files, one of which quoted a full Supabase token in
#      its body. Tracked since 2026-05-11, readable by five collaborators.
#   2. `.env.backup-20260428-004952`, a plaintext .env holding six live keys,
#      committed and left in the tree for three months.
#   3. `.n8n_onboarding_env_snapshot.json`, swept in by a `cc-sync` `git add -A`,
#      holding a LIVE Stripe `sk_live_` key and the PRODUCTION onboarding bridge
#      HMAC.
#
# The junk-file gate passed all three, and correctly so: it objects to junk being
# tracked, and none of those files were junk. Nothing in the pipeline looked at
# CONTENT. That is the gap this closes.
#
# TWO LAYERS, because either one alone would have missed a real case:
#
#   VALUE layer   Compares staged content against the actual values in the local
#                 env files. Near-zero false positives, and it catches a secret
#                 no pattern would recognize. Local only; there is no env file in
#                 CI, so this layer reports itself unavailable there.
#   PATTERN layer Vendor prefixes plus a generic "NAME_KEY = <long string>"
#                 detector. This is the layer that catches a credential which is
#                 NOT in your env, which is exactly how the Stripe key got in.
#
# NEVER PRINTS A SECRET. Findings name the file, the line number, and the
# detector. That is deliberate: a scanner that echoes what it found turns your
# terminal scrollback and CI log into the next copy of the leak.
#
# ONLY TRACKED OR STAGED CONTENT CAN FAIL, enumerated through git, so a gitignored
# file on disk is invisible here by construction. Same principle as the junk gate.
#
# THE DENOMINATOR IS PART OF THE VERDICT (GTM-1590, 2026-08-31). This gate always
# printed how many paths it checked, and twice in two days that count was a small
# fraction of what was staged while the line still read "passed". Both shortfalls
# were in plain text and were read past, so an honest count is necessary and is not
# sufficient. The summary now prints "N of M path(s) checked" with every skip and
# its reason, because "0 of 1 checked, 1 skipped (renamed)" cannot be misread the
# way a bare "0 path(s) checked" was.
#
# Modes:
#   (default)   compare against a base ref; what a pull request would add
#   --staged    inspect the index; used by the pre-commit hook
#   --audit     inspect every tracked file; used for one-time cleanups
#
# Usage:
#   secret_scan_gate.sh [--base <ref>]
#   secret_scan_gate.sh --staged
#   secret_scan_gate.sh --audit
#
# Bypass, when you genuinely mean it:
#   git commit --no-verify
#   or add a line to .secret-scan-allow (see ALLOWLIST in the python block)
#
# IMPLEMENTATION NOTE, learned the hard way: the python body is delivered through
# a QUOTED heredoc. An earlier version used `python3 -c '...'` and the regexes
# contain single quotes, which closed the shell string and produced a syntax
# error on every invocation. A gate that cannot parse itself is worse than no
# gate, since `set -e` in a caller would treat the crash as a pass.
set -uo pipefail

MODE="diff"
BASE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --audit)  MODE="audit" ;;
    --staged) MODE="staged" ;;
    --base)   shift; BASE="${1:-}" ;;
    -h|--help) sed -n '2,60p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "secret_scan_gate: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

command -v python3 >/dev/null 2>&1 || { echo ">> secret scan skipped: no python3" >&2; exit 0; }

# THE FILTER, and why R and T are in it (GTM-1590).
#
# This used to read --diff-filter=ACM. Excluding D is right: a deleted path has no
# content left to scan. Excluding R was WRONG, because a renamed file's content
# still ships, and git classifies an edited-and-moved file as R as soon as the
# similarity index clears its threshold. So the ordinary motion of editing a file
# and moving it in one commit, which is exactly what retiring a register entry or
# reorganising a docs tree looks like, rode past this gate entirely.
#
# Measured on gtmify-config: commit ba71968 staged four renames and one
# modification and the gate reported "1 path(s) checked"; commit c5925f8 was a
# single `git mv` plus an edit and reported "0 path(s) checked" while carrying a
# real 7-insertion change. Reproduced from scratch on 2026-08-31 before this fix.
#
# T (typechange) joins them for the same reason: a symlink becoming a regular file
# is new content arriving. D stays out, and is counted and named as a skip below
# rather than silently vanishing from the denominator.
#
# --name-only prints a rename's DESTINATION path only, never its source, so
# ALL_PATHS and PATHS stay directly comparable and the counts add up.
#
# core.quotePath=false, on every command that lists paths (GTM-12302): by default
# git prints a name holding an accented letter in quotes with the letter escaped,
# which is not a name anything can open, so such a file was never read.
case "$MODE" in
  staged)
    ALL_PATHS=$(git -c core.quotePath=false diff --cached --name-only)
    PATHS=$(git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMRT)
    ;;
  audit)
    ALL_PATHS=$(git -c core.quotePath=false ls-files)
    PATHS="$ALL_PATHS"
    ;;
  diff)
    if [ -z "$BASE" ]; then
      BASE=$(git symbolic-ref -q --short refs/remotes/origin/HEAD 2>/dev/null || echo "origin/main")
    fi
    if ALL_PATHS=$(git -c core.quotePath=false diff --name-only "$BASE"...HEAD 2>/dev/null); then
      PATHS=$(git -c core.quotePath=false diff --name-only --diff-filter=ACMRT "$BASE"...HEAD 2>/dev/null)
    else
      ALL_PATHS=$(git -c core.quotePath=false ls-files)
      PATHS="$ALL_PATHS"
    fi
    ;;
esac

# Counted here rather than in python, so the deleted paths that are deliberately
# never handed to the scanner still appear in the denominator it prints.
if [ -z "$ALL_PATHS" ]; then
  SSG_TOTAL=0
else
  SSG_TOTAL=$(printf '%s\n' "$ALL_PATHS" | wc -l | tr -d ' ')
fi

if [ -z "$PATHS" ]; then
  if [ "$SSG_TOTAL" -eq 0 ]; then
    echo ">> secret scan passed. 0 of 0 path(s) checked, mode=$MODE."
  else
    echo ">> secret scan passed. 0 of $SSG_TOTAL path(s) checked, mode=$MODE."
    echo ">>   skipped: $SSG_TOTAL deleted"
  fi
  exit 0
fi

# `mktemp -t ssg_paths` is a BSD spelling: macOS treats the argument as a PREFIX and
# appends its own randomness, GNU coreutils treats it as a TEMPLATE and refuses with
# "too few X's in template". This gate had only ever run on macOS, so on every Linux
# host it produced an empty $SSG_LIST, handed python an empty path, and died with
# IsADirectoryError. Found by the new test suite on the first CI run, 2026-08-31.
#
# It failed CLOSED, so nothing was let through, but a gate that crashes on every
# commit is a gate that gets uninstalled. An explicit template works on both.
SSG_LIST=$(mktemp "${TMPDIR:-/tmp}/ssg_paths.XXXXXX")
if [ -z "$SSG_LIST" ] || [ ! -f "$SSG_LIST" ]; then
  echo ">> secret scan ERROR: could not create a temporary file. Nothing was scanned." >&2
  exit 1
fi
printf '%s\n' "$PATHS" > "$SSG_LIST"
trap 'rm -f "$SSG_LIST"' EXIT
# SSG_BASE is the ref a diff run compares against; the allowlist is read there
# (GTM-8560). It is empty in --staged and --audit, which do not use it.
SSG_BASE="$BASE"
export SSG_LIST SSG_MODE="$MODE" SSG_TOTAL SSG_BASE

python3 - <<'PY'
import bisect, os, re, stat, subprocess, sys, pathlib

# A path is bytes to git. Names are decoded as UTF-8 here whatever the locale says,
# with surrogateescape so that one which is not valid UTF-8 survives to be reported
# instead of crashing the scan, and encoded back with path_bytes() to be opened.
def path_text(raw):
    return raw.decode("utf-8", "surrogateescape")

def path_bytes(p):
    return p.encode("utf-8", "surrogateescape")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

mode = os.environ.get("SSG_MODE", "staged")
# Only the empty string is dropped: a name made of spaces is still a path.
paths = [p for p in path_text(pathlib.Path(os.environ["SSG_LIST"]).read_bytes()).split("\n") if p]

# ── ALLOWLIST ────────────────────────────────────────────────────────────────
# sops-encrypted files hold ciphertext by design; scanning them is pure noise.
SKIP_SUFFIX = (".sops", ".sops.yaml", ".sops.yml", ".age", ".bundle", ".pack",
               ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar",
               ".woff", ".woff2", ".ico", ".mp4", ".mov")
SKIP_DIRS = ("node_modules/", ".git/", "dist/", "build/")

# ── vendor/ IS NOT UNCONDITIONALLY A DEPENDENCY DIRECTORY (GTM-1590) ─────────
# "vendor/" used to sit in SKIP_DIRS beside node_modules, on the dependency-directory
# convention where it means third-party code nobody here wrote. In this estate that
# convention is false: gtmify/app/vendor is the vendor DOCUMENTATION mirror, twenty
# first-party-committed trees that sessions actively author, and a worked API example
# is exactly where a live key gets pasted. A commit staging three paths under vendor/
# reported "0 path(s) checked" on 2026-08-29.
#
# So it is qualified rather than named: skipped only when a package manager has
# actually marked the tree vendored. Go writes vendor/modules.txt, Composer writes
# vendor/autoload.php. Neither marker exists anywhere in this estate, so vendor/ is
# now scanned here, and a repo that really does vendor its dependencies still gets
# the skip without needing to know this gate exists.
VENDOR_MARKERS = ("vendor/modules.txt", "vendor/autoload.php")
vendor_is_dependencies = any(pathlib.Path(m).is_file() for m in VENDOR_MARKERS)

# Per-repo escape hatch: one path per line in .secret-scan-allow, reason after "#".
#
# WHICH COPY OF THE FILE COUNTS (GTM-8560). This used to read the working tree in
# every mode, so one commit could add a secret-bearing file AND the allowlist line
# that exempts it, and pass. An exemption now has to exist BEFORE the change under
# scan: at HEAD for --staged (the pre-commit hook), at the base ref for a diff run
# (CI). It must ALSO still be present in the copy being committed (the index and the
# working tree for --staged, the working tree for a diff run), so a change that
# REMOVES an allowlist line has that path scanned at once, as it was before.
#
# The result is the intersection, so it can only exempt FEWER paths than the old
# working-tree read did, never more. A base that cannot be read (an unknown ref, or
# a repo with no commit yet) contributes an empty set: no exemptions, fail closed.
# --audit keeps reading the working tree, since it inspects the tree as it stands.
#
# THE ONE MERGE CASE (GTM-10456, tightened by GTM-10464). On a conflicted merge-up
# the pre-commit hook runs with HEAD at the branch tip, while an allowlist line can
# arrive through MERGE_HEAD, the parent being merged in. If that parent is the
# staging tip, the line was already reviewed and CI-gated there, so it DOES predate
# the change, yet reading only HEAD dropped it and refused the merge. So in --staged
# mode the "before" set is HEAD's allowlist UNION the lines of MERGE_HEAD's that
# meet both of these:
#   1. MERGE_HEAD is an ancestor of refs/remotes/origin/staging or of
#      refs/remotes/origin/main (`git merge-base --is-ancestor`).
#   2. The line is still in the allowlist at the tip of EVERY one of those refs that
#      contains MERGE_HEAD. An old commit therefore cannot bring back a line that
#      either branch has since removed.
# A protected ref that does not exist, or does not contain MERGE_HEAD, is not
# consulted. A git error on one that exists means no exemption at all: fail closed.
#
# MERGE_HEAD is read from its file in the git directory, never looked up as a ref,
# because a branch or a tag can have that name with no merge in progress. The file
# must hold exactly one full commit id. A merge of several branches at once writes
# one id per branch, and it gets no exemption from any of them.
#
# The union is still intersected with the index and the working tree. So merging an
# unreviewed branch gets no exemption from it; a line the merge resolution adds
# (present on neither parent) is refused; and a line the merge result removes has
# its path scanned at once. With no merge in progress, and in every other mode,
# nothing here applies.
def parse_allow(text):
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(line)
    return out

def allow_at(spec):
    """The allowlist as git stores it at `spec` (e.g. HEAD:.secret-scan-allow, or
    :.secret-scan-allow for the index); an empty set when git cannot read it."""
    r = subprocess.run(["git", "show", spec], capture_output=True)
    if r.returncode != 0:
        return set()
    return parse_allow(r.stdout.decode("utf-8", "replace"))

PROTECTED_REFS = ("refs/remotes/origin/staging", "refs/remotes/origin/main")

# The three states of the MERGE_HEAD file. The first and the last both give no
# exemption today, and stay separate so that a later rule can apply to one alone.
NO_MERGE, ONE_COMMIT, UNUSABLE = "no merge", "one commit", "unusable"

def commit_id(name):
    """The full id of the commit `name` resolves to, or "" when git finds none."""
    r = subprocess.run(["git", "rev-parse", "-q", "--verify", name + "^{commit}"],
                       capture_output=True)
    return r.stdout.decode("ascii", "replace").strip() if r.returncode == 0 else ""

def read_merge_head():
    """(state, commit id) from the MERGE_HEAD file; the id is "" unless the state
    is ONE_COMMIT. Anything that is neither "no file" nor one id is UNUSABLE."""
    r = subprocess.run(["git", "rev-parse", "--git-path", "MERGE_HEAD"], capture_output=True)
    if r.returncode != 0 or not r.stdout.strip():
        return UNUSABLE, ""
    # The path can be relative to the folder git ran in. That is this process's own
    # folder, which nothing here changes, so it opens as printed. In a linked
    # worktree git prints the file in that worktree's own git folder.
    path = r.stdout[:-1] if r.stdout.endswith(b"\n") else r.stdout
    try:
        os.lstat(path)
    except FileNotFoundError:
        return NO_MERGE, ""
    except OSError:
        return UNUSABLE, ""
    try:
        with open(path, "rb") as f:
            held = f.read()
    except OSError:
        return UNUSABLE, ""
    if held.endswith(b"\n"):
        held = held[:-1]
    if not re.fullmatch(rb"[0-9a-fA-F]+", held):
        return UNUSABLE, ""
    # git also resolves a shortened id, or a branch whose name is hexadecimal. The
    # length check refuses both, at whatever id length this repository uses.
    sha = commit_id(held.decode("ascii"))
    if not sha or len(sha) != len(held):
        return UNUSABLE, ""
    return ONE_COMMIT, sha

class GitUnclear(Exception):
    """git failed, or gave an answer that is neither yes nor no."""

def protected_tip(ref):
    """The commit at the tip of `ref`, or "" when the ref does not exist."""
    # Exit 0 is "exists" and 2 is "missing". 1 is a failed lookup, and a git too old
    # to know --exists (before 2.43) exits 129; neither may be taken for "missing".
    r = subprocess.run(["git", "show-ref", "--exists", ref], capture_output=True)
    if r.returncode == 2:
        return ""
    tip = commit_id(ref) if r.returncode == 0 else ""
    if not tip:
        raise GitUnclear(ref)
    return tip

def tip_contains(tip, sha):
    """Whether `sha` is `tip` or an ancestor of it."""
    r = subprocess.run(["git", "merge-base", "--is-ancestor", sha, tip], capture_output=True)
    if r.returncode not in (0, 1):
        raise GitUnclear(tip)
    return r.returncode == 0

def reviewed_lines(sha):
    """The allowlist lines of commit `sha` that count as reviewed: `sha` is in at
    least one protected ref, and the line is at the tip of every one it is in."""
    lines = allow_at(sha + ":.secret-scan-allow")
    reviewed = False
    try:
        for ref in PROTECTED_REFS:
            tip = protected_tip(ref)
            if not tip:
                continue
            inside = tip_contains(tip, sha)
            if not inside:
                continue
            reviewed = True
            lines = lines & allow_at(tip + ":.secret-scan-allow")
    except GitUnclear:
        return set()
    return lines if reviewed else set()

ap = pathlib.Path(".secret-scan-allow")
worktree_allow = parse_allow(ap.read_text()) if ap.is_file() else set()

if mode == "audit":
    allow = worktree_allow
elif mode == "staged":
    before = allow_at("HEAD:.secret-scan-allow")
    merge_state, merge_sha = read_merge_head()
    if merge_state == ONE_COMMIT:
        before = before | reviewed_lines(merge_sha)
    allow = (before
             & allow_at(":.secret-scan-allow")
             & worktree_allow)
else:
    base = os.environ.get("SSG_BASE", "")
    allow = (allow_at(base + ":.secret-scan-allow") if base else set()) & worktree_allow

# Things that look like secrets but are not.
#
# The second line was added with GTM-1590, when un-skipping vendor/ first exposed the
# gate to twenty trees of vendor documentation. Every term here is an explicit
# admission by the document that the value is not real: "replace-with-at-least-32-
# random-characters", "asdfasdfasdf", "tr_preview_1234567890", "secret-from-trigger-
# dev". Each was measured as a live false positive in gtmify/app/vendor on
# 2026-08-31; none of them widens the gate against a value that is actually a secret.
PLACEHOLDER = re.compile(
    r"(REDACTED|EXAMPLE|PLACEHOLDER|CHANGEME|CHANGE_ME|YOUR[_-]|<[^>]{2,}>|xxxx|XXXX|\.\.\.|"
    r"dummy|sample|test[_-]?only|FAKE|NOT[_-]?REAL|"
    r"replace[_-]?with|asdfasdf|1234567890|secret[_-]from)", re.I)

# Vendor sample keys published in the vendor's OWN public documentation. Matched as
# exact literals, never as a shape, so this can never widen into a class. Stripe has
# printed this key in its API reference for a decade; it appears in eight files of
# gtmify/app/vendor/stripe-docs and is not a credential to anything.
#
# Written as prefix plus body rather than as one literal, and NOT arbitrary
# obfuscation: the detector matches on the prefix, so splitting exactly there is
# what lets this gate go on scanning its own source. The alternative was an
# allowlist entry for scripts/secret_scan_gate.sh, which would have made the one
# file where a credential must never hide the one file nobody reads. The value
# compared at runtime is still the exact literal.
KNOWN_PUBLIC_SAMPLES = (
    "sk_" + "test_" + "BQokikJOvBiI2HlWgH4olfQ2",
)

# Object IDs whose prefix collides with a credential prefix. A Stripe REFUND id is
# the four characters "re_1" followed by twenty-four base62 characters, which the
# Resend-key detector matches exactly; five such hits were measured in stripe-docs.
# (Spelled out rather than quoted, so that this gate can still scan its own source
# instead of needing an allowlist entry for the comment describing its detectors.)
# The guard is narrow on purpose: it fires
# only where the match is the value of a JSON "id" field, which is a place a
# credential is never legitimately assigned, rather than loosening the re_ pattern
# itself and losing a real Resend key.
JSON_ID_VALUE = re.compile(r'"id"\s*:\s*"[A-Za-z0-9_]+"')

# ── PATTERN layer ────────────────────────────────────────────────────────────
PATTERNS = [
    ("stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("stripe test secret key", re.compile(r"\bsk_test_[0-9A-Za-z]{20,}")),
    ("openrouter key",         re.compile(r"\bsk-or-v1-[0-9a-f]{32,}")),
    ("openai-style key",       re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}")),
    ("supabase PAT",           re.compile(r"\bsbp_[0-9a-f]{36,}")),
    ("supabase secret key",    re.compile(r"\bsb_secret_[A-Za-z0-9_-]{16,}")),
    ("slack token",            re.compile(r"\bxox[bpasr]-[0-9A-Za-z-]{12,}")),
    ("github token",           re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("gitlab token",           re.compile(r"\bglpat-[A-Za-z0-9_-]{18,}")),
    ("aws access key id",      re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("age private key",        re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{50,}")),
    ("pem private key",        re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("resend key",             re.compile(r"\bre_[A-Za-z0-9]{20,}")),
    ("n8n api key",            re.compile(r"\bn8n_api_[A-Za-z0-9]{20,}")),
    ("jwt",                    re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}")),
    # The generic one. This catches a credential whose vendor prefix we do not
    # know, which is how the Stripe key arrived inside a JSON snapshot.
    #
    # The lookahead was added with GTM-1590. Assigning a secret-named variable FROM
    # process.env, app.env, import.meta.env, os.environ or a shell expansion is the
    # correct handling of a secret, not a leak of one: the literal is elsewhere by
    # construction. Four such lines in gtmify/app/vendor were measured firing on
    # 2026-08-31, all of them library setup examples doing exactly the right thing.
    ("secret-shaped assignment",
     re.compile(r"""['"]?[A-Z][A-Z0-9_]{2,}_(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIAL)S?['"]?"""
                r"""\s*[:=]\s*['"]?"""
                r"""(?!process\.env\.|app\.env\.|import\.meta\.env\.|os\.environ|ENV\[|\$\{|\$[A-Za-z_])"""
                r"""[A-Za-z0-9_\-.]{20,}""")),
    # GTM-12787: twelve fixed-prefix vendor shapes the transcript redactor found
    # missing. Appended, never interleaved: the redactor vendors this list and
    # drift-checks it as one ordered block. Bearer and cookie values, generic URL
    # userinfo and lowercase assignments stay redactor-only, since they match
    # ordinary code and docs and a gate pattern for them would block real commits.
    # No class below admits a bracket or angle bracket, so none can match a
    # redaction marker.
    ("google api key",         re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("google oauth client secret", re.compile(r"\bGOCSPX-[0-9A-Za-z_-]{20,}")),
    ("sendgrid key",           re.compile(r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{30,}")),
    ("npm token",              re.compile(r"\bnpm_[0-9A-Za-z]{36}")),
    ("linear key",             re.compile(r"\blin_(?:api|oauth)_[0-9A-Za-z]{32,}")),
    ("notion token",           re.compile(r"\b(?:secret|ntn)_[0-9A-Za-z]{40,}")),
    ("hubspot private app token",
     re.compile(r"\bpat-(?:na|eu)[0-9]-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")),
    ("trigger.dev key",        re.compile(r"\btr_(?:dev|prod|stg|pat)_[0-9A-Za-z]{20,}")),
    ("stripe restricted test key", re.compile(r"\brk_test_[0-9A-Za-z]{20,}")),
    ("stripe webhook secret",  re.compile(r"\bwhsec_[0-9A-Za-z]{24,}")),
    ("slack webhook url",
     re.compile(r"\bhttps://hooks\.slack\.com/services/T[0-9A-Za-z]{8,}/B[0-9A-Za-z]{8,}/[0-9A-Za-z]{24,}")),
    ("discord webhook url",
     re.compile(r"\bhttps://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[0-9A-Za-z_-]{30,}")),
    ("cloudflare token",       re.compile(r"\bcf(?:k|ut|at|ast)_[A-Za-z0-9_-]{40,}")),
    # GTM-13191: three shapes with no vendor prefix. The transcript redactor applies
    # this list in order, replaces each match with "[REDACTED:<label>]" and runs the
    # list again, which fixes four things here. The prose rule comes first, because
    # the other two replace the word it starts from. One prose match takes the whole
    # run of values. No label holds a word the prose rule starts from. And whatever
    # these rules must not match is refused by the pattern itself, since a copy of
    # the list has none of the code below. The redactor also reads whole strings, so
    # no gap may cross a line break: use [ \t]*, never a bare \s*.
    #
    # The word, then every backticked value that starts within 120 characters of it
    # or of the value before. PROSE_VALUE below repeats the value's text.
    ("credential in prose",
     re.compile(r"""\b(?i:password|passwd|passphrase|passcode)\b"""
                r"""(?:[^{}\r\n]{0,120}?"""
                r"""`(?=[^\s"'`/\\:.=,;$()\[\]{}<>]{0,63}[A-Za-z])"""
                r"""(?=[^\s"'`/\\:.=,;$()\[\]{}<>]{0,63}[0-9])"""
                r"""[^\s"'`/\\:.=,;$()\[\]{}<>]{6,64}`)+""")),
    # An uppercase name, quoted or not, with an optional type before the "=". The
    # value may not be exactly one marker, the name itself, a template, a shell
    # variable or an op reference. Its last line tries escaped quotes first, then
    # a value that ends in a backslash.
    ("credential assignment",
     re.compile(r"""(?<![A-Za-z0-9_])(?P<name>[A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE))"""
                r"""(?:["'`](?:[ \t]*\])?)?[ \t]*"""
                r"""(?::[ \t]*(?:&?(?:'static[ \t]+)?[A-Za-z_][A-Za-z0-9_.]*(?:[\[<][^\r\n"'`=:;{}()]{0,80}[\]>])?\??"""
                r"""(?:[ \t]*\|[ \t]*[A-Za-z_][A-Za-z0-9_.]*)*[ \t]*)?=|[:=])[ \t]*"""
                r"""(?P<quote>["'`])"""
                r"""(?!\[REDACTED:[^\[\]"'`\r\n]+\](?P=quote)|(?P=name)(?P=quote)|<|\{\{|\{%|op://|\$[A-Za-z_{(])"""
                r"""(?P<value>(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n]){1,200}|(?:(?!(?P=quote))[^\r\n]){1,200})(?P=quote)""")),
    # .type( or .fill( with a quoted selector naming the field, then the value. The
    # same values are refused, except that there is no name to compare with.
    ("credential typed into a field",
     re.compile(r"""\.(?:type|fill)\([ \t]*(?P<selector>["'`])"""
                r"""(?=(?:\\[^\r\n]|(?!(?P=selector))[^\\\r\n])*?(?i:password|passwd))"""
                r"""(?:\\[^\r\n]|(?!(?P=selector))[^\\\r\n])*(?P=selector)[ \t]*,[ \t]*"""
                r"""(?P<quote>["'`])"""
                r"""(?!\[REDACTED:[^\[\]"'`\r\n]+\](?P=quote)|<|\{\{|\{%|op://|\$[A-Za-z_{(])"""
                r"""(?P<value>(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n]){1,200}|(?:(?!(?P=quote))[^\r\n]){1,200})(?P=quote)""")),
]

# ── VALUE layer ──────────────────────────────────────────────────────────────
# Not every long env value is a secret. An audit of gtmify-config surfaced
# SUPABASE_URL and SUPERGROW_WORKSPACE_ID this way: a URL and an identifier,
# both harmless, both over 20 chars. Blocking on those would have made the gate
# fire on legitimate commits, which is how a gate earns a permanent --no-verify.
NON_SECRET_NAME = re.compile(
    r"_(URL|URI|ID|HOST|HOSTNAME|DOMAIN|REGION|PROJECT|WORKSPACE|WORKSPACE_ID|BASE|"
    r"BASE_URL|ACCOUNT|EMAIL|USER|USERNAME|PATH|DIR|REF|SLUG|MODE|ENV|VERSION|NAME|"
    r"CHANNEL|TEAM|ORG|BUCKET|TABLE|DB|DATABASE|PORT|TIMEOUT|LOCALE)$")

# Keys that are publishable BY DESIGN. A Supabase anon key ships in browser
# JavaScript; treating it as a leak would block legitimate client config and
# teach people to bypass the gate. Row-level security, not secrecy, is what
# protects these.
PUBLISHABLE_NAME = re.compile(r"(ANON_KEY|PUBLISHABLE_KEY|PUBLIC_KEY|_PUBLIC$|CLIENT_ID)$")

def load_env_values():
    vals = {}
    for envf in (pathlib.Path.home() / ".claude/.env",
                 pathlib.Path.home() / ".claude/.env.local",
                 pathlib.Path("hooks/.env")):
        try:
            for line in envf.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip("'").strip('"')
                if len(v) < 20 or PLACEHOLDER.search(v):
                    continue
                if NON_SECRET_NAME.search(k) or PUBLISHABLE_NAME.search(k):
                    continue
                # A URL or an email address is a locator, not a credential.
                if "://" in v or "@" in v:
                    continue
                vals[v] = k
        except Exception:
            continue
    return vals

env_vals = load_env_values()

# ── A PATH THAT CANNOT BE OPENED IS NOT A SKIP (GTM-12302) ───────────────────
# content_of() used to return empty bytes both for an empty file and for one it
# could not open, so the second passed as "no readable content". It now returns
# None when the path could not be read, and any such path fails the scan. Three
# kinds of path are not failures: an empty file (a named skip), a symlink (read as
# its link text, which is what git stores) and a submodule (a named skip).
def submodule_paths():
    """The submodules, as git prints their names. Decided by the git mode 160000
    alone: in the index for --staged and --audit, at HEAD for a diff run. Never
    inferred from a failed read or a folder, since reading a submodule's entry
    SUCCEEDS when its commit happens to be in the local repository."""
    listing = {"staged": ["ls-files", "-s", "--full-name", ":/"],
               "audit": ["ls-files", "-s"]}.get(mode, ["ls-tree", "-r", "--full-tree", "HEAD"])
    r = subprocess.run(["git", "-c", "core.quotePath=false"] + listing, capture_output=True)
    if r.returncode != 0:
        return set()    # a submodule is then unreadable, which fails closed
    return {path_text(line.split(b"\t", 1)[1]) for line in r.stdout.split(b"\n")
            if line.startswith(b"160000 ") and b"\t" in line}

submodules = submodule_paths()

def name_is_unreadable(p):
    """True for a name git still quotes even with core.quotePath=false (it holds a
    quote mark, a backslash or a control character; an unquoted name never starts
    with a quote mark) and for a name that is not valid UTF-8."""
    if p.startswith('"'):
        return True
    try:
        p.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False

def content_of(path):
    """The bytes git stores or would store for `path`; None if it cannot be read."""
    name = path_bytes(path)
    if mode == "staged":
        # ":0:" names the stage, so a path that itself starts "0:" is not misread
        # as a stage number. For a symlink the blob is already its link text.
        r = subprocess.run([b"git", b"cat-file", b"blob", b":0:" + name], capture_output=True)
        return r.stdout if r.returncode == 0 else None
    try:
        kind = os.lstat(name).st_mode
        if stat.S_ISLNK(kind):
            return os.readlink(name)
        if not stat.S_ISREG(kind):
            return None
        with open(name, "rb") as f:
            return f.read()
    except OSError:
        return None

# ── WHEN A MATCH IS IGNORED (GTM-12302) ──────────────────────────────────────
# Each reason applies to ONE detector match, never to its whole line. All four used
# to skip the line, so a real key passed whenever its line also held three dots, the
# word "example", a presigned-URL parameter or a JSON "id" field.
ASSIGNMENT = "secret-shaped assignment"

def value_start(m):
    """Where an assignment match's value begins: after its first ":" or "=". The
    variable name before that can hold neither."""
    return m.start() + re.search(r"[:=]", m.group(0)).end()

CREDENTIAL_NAME = "X-Amz-Credential"
# What may stand between the name and its value: "=", or a colon with optional
# spaces and an optional quote on each side, as in JSON.
CREDENTIAL_SEPARATOR = re.compile(r"""=|["']? *: *["']?""")

def starts_credential_value(m, line):
    """True when the match starts exactly where an X-Amz-Credential value starts:
    nothing but one separator lies between it and the nearest name before it."""
    name = line.rfind(CREDENTIAL_NAME, 0, m.start())
    return name >= 0 and bool(
        CREDENTIAL_SEPARATOR.fullmatch(line, name + len(CREDENTIAL_NAME), m.start()))

# The three rules of GTM-13191. Only their VALUES can excuse a match: a placeholder
# word in the variable name, the selector or the words before the value does not.
PROSE = "credential in prose"
VALUE_RULES = (PROSE, "credential assignment", "credential typed into a field")
# One value of the prose rule, in the rule's own text; the test suite compares them.
PROSE_VALUE = re.compile(
    r"""`(?=[^\s"'`/\\:.=,;$()\[\]{}<>]{0,63}[A-Za-z])"""
    r"""(?=[^\s"'`/\\:.=,;$()\[\]{}<>]{0,63}[0-9])"""
    r"""[^\s"'`/\\:.=,;$()\[\]{}<>]{6,64}`""")

def values_of(label, m):
    """The text that may excuse a match of one of VALUE_RULES: every value in a
    prose run, else the one value up to the first quote mark of the kind that
    opened it, escaped or not (GTM-13442). A value ending in a backslash runs on
    to a later quote mark, and the words it takes in there excuse nothing."""
    if label == PROSE:
        return PROSE_VALUE.findall(m.group(0))
    return [m.group("value").split(m.group("quote"), 1)[0]]

def is_ignored(label, m, line, id_spans):
    # Here a match is ignored only when EVERY value in it is a placeholder or a
    # vendor's published sample, so one of those cannot hide a real value beside it.
    if label in VALUE_RULES:
        return all(PLACEHOLDER.search(v) or any(s in v for s in KNOWN_PUBLIC_SAMPLES)
                   for v in values_of(label, m))
    # A placeholder word inside the match. For an assignment it must be in the
    # value: YOUR_ or FAKE_ in the variable name says nothing about the value.
    text = m.string[value_start(m):m.end()] if label == ASSIGNMENT else m.group(0)
    if PLACEHOLDER.search(text):
        return True
    # A signed link names its key id at the very start of the X-Amz-Credential
    # value, and carries a signature rather than the secret key. Only a key id at
    # that exact position is ignored (GTM-12351). The kind of id is no excuse: an
    # ASIA id is temporary, but an AKIA id is long-lived. So a key later in the
    # value or elsewhere on the line is reported, and X-Amz-Signature alone
    # excuses nothing.
    if label == "aws access key id" and starts_credential_value(m, line):
        return True
    # A vendor's own published sample key, matched as an exact literal.
    if any(s in m.group(0) for s in KNOWN_PUBLIC_SAMPLES):
        return True
    # A JSON object id, which collides with the Resend prefix re_.
    if label == "resend key":
        i = bisect.bisect_right(id_spans, (m.start(), len(line))) - 1
        if i >= 0 and m.end() <= id_spans[i][1]:
            return True
    return False

def fires(label, rx, line, id_spans):
    """True when any match of this detector on the line is not ignored. After an
    ignored match the search resumes INSIDE it, so a key that starts there is
    looked at too. A prose match already holds every value its run can reach, so
    there the search resumes after it; resuming inside would read a long run of
    placeholders once per word in it."""
    m = rx.search(line)
    while m:
        if not is_ignored(label, m, line, id_spans):
            return True
        if label == PROSE:
            m = rx.search(line, m.end())
        else:
            m = rx.search(line, value_start(m) if label == ASSIGNMENT else m.start() + 1)
    return False

findings = []
unreadable = []
checked = 0

# Every path that is not read is counted under a REASON. The gate's whole failure
# mode was a shortfall it reported as a bare number, so a skip that cannot name
# itself is not allowed to exist. GTM-1590.
skips = {}
def skipped(reason):
    skips[reason] = skips.get(reason, 0) + 1

def in_dir(path, d):
    return path.startswith(d) or ("/" + d) in path

for p in paths:
    if p in allow:
        skipped("allowlisted in .secret-scan-allow")
        continue
    # Before the type and folder rules, which cannot be trusted on such a name.
    if name_is_unreadable(p):
        unreadable.append(p)
        continue
    if p.endswith(SKIP_SUFFIX):
        skipped("encrypted or binary file type")
        continue
    if any(in_dir(p, d) for d in SKIP_DIRS):
        skipped("dependency or build directory")
        continue
    if vendor_is_dependencies and in_dir(p, "vendor/"):
        skipped("vendored dependencies")
        continue
    if p in submodules:
        skipped("submodule")
        continue
    blob = content_of(p)
    if blob is None:
        unreadable.append(p)
        continue
    if not blob:
        skipped("no readable content")
        continue
    if b"\x00" in blob[:8000]:
        skipped("binary content")
        continue
    text = blob.decode("utf-8", errors="replace")
    checked += 1
    lines = text.split("\n")

    # VALUE layer first: the higher-confidence signal.
    for val, name in env_vals.items():
        if val in text:
            ln = next((i + 1 for i, l in enumerate(lines) if val in l), 0)
            findings.append((p, ln, "LIVE VALUE of $" + name))

    # PATTERN layer.
    for i, line in enumerate(lines, 1):
        id_spans = [m.span() for m in JSON_ID_VALUE.finditer(line)]
        for label, rx in PATTERNS:
            if fires(label, rx, line, id_spans):
                findings.append((p, i, label))
                break

seen = set()
uniq = []
for f in findings:
    if f not in seen:
        seen.add(f)
        uniq.append(f)

if uniq:
    print("")
    print(">> SECRET SCAN FAILED. A live credential would become tracked content.")
    print("   Values are deliberately not printed.")
    print("")
    for p, ln, what in uniq:
        print("   {}:{}  {}".format(p, ln, what))
    print("")
    print("   Fix, in order of preference:")
    print("     1. Move the value into sops (.env.sops) and reference it, or keep it")
    print("        in a gitignored file outside the repo.")
    print("     2. Redact it in the file if the file itself must stay.")
    print("     3. If this is a false positive, add the path to .secret-scan-allow")
    print("        with a reason, or bypass once with: git commit --no-verify")
    print("")
    if not env_vals:
        print("   NOTE: no local env file found, so only the pattern layer ran.")

# Programs in other repositories read a line shaped like "   path:12  label" as a
# found credential, so the form of this block is fixed (GTM-12302).
if unreadable:
    print(">> SECRET SCAN FAILED. {} path(s) could not be read, so the scan is incomplete.".format(
        len(unreadable)))
    for p in unreadable:
        print("   could not read: {}".format(path_bytes(p).decode("utf-8", "backslashreplace")))

if uniq or unreadable:
    # A refusal states its coverage for the same reason a pass does: knowing the
    # gate found something says nothing about how much of the commit it read.
    print("   Coverage: {} of {} path(s) in scope were read.".format(
        checked, int(os.environ.get("SSG_TOTAL") or len(paths))))
    sys.exit(1)

# ── THE VERDICT, WITH ITS DENOMINATOR ────────────────────────────────────────
# total is what git said was in scope; checked is what was actually read. The
# difference is enumerated by reason and never left as a residual, so a summary
# whose parts do not add up to its total is itself visible as a defect.
total = int(os.environ.get("SSG_TOTAL") or len(paths))
deleted = total - len(paths)
if deleted > 0:
    skips["deleted"] = skips.get("deleted", 0) + deleted

extra = "" if env_vals else " (value layer unavailable: no local env file)"
print(">> secret scan passed. {} of {} path(s) checked, mode={}{}.".format(
    checked, total, mode, extra))
if skips:
    parts = ", ".join("{} {}".format(n, reason)
                      for reason, n in sorted(skips.items(), key=lambda kv: (-kv[1], kv[0])))
    print(">>   skipped: {}".format(parts))
accounted = checked + sum(skips.values())
if accounted != total:
    print(">>   WARNING: {} checked plus {} skipped does not equal {} in scope. "
          "The gate is not seeing everything it thinks it is.".format(
              checked, sum(skips.values()), total))
sys.exit(0)
PY
