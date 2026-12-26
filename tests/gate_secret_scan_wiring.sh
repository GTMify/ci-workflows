#!/usr/bin/env bash
#
# gate_secret_scan_wiring.sh: prove the "Secret scan" step in gate.yml is WIRED.
#
# tests/secret_scan_gate_test.sh proves the script works. This proves the step a
# caller actually runs: it reads the step's `run:` block out of gate.yml,
# checks its `if:` and its position after the junk gate, substitutes the two
# steps.base outputs the way Actions would, and executes the block verbatim inside
# throwaway fixture repositories. A step that drifted from the script, lost its
# guard, or stopped refusing an empty scan turns this red. GTM-8555. It also walks
# the job to show which steps each tier runs, with and without the secret_scan
# input, and what the job summary line says about them. GTM-13191.
#
# Not named *_test.sh on purpose: self-test.yml runs it as its own caller-shape
# job, so the per-suite loop does not run it a second time.
#
# Fixtures are synthetic. The red case's secret-shaped line is assembled at run
# time, so no literal that the scanner (or GitHub push protection) would flag ever
# sits in this file; this repo audits itself with the same scanner.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATE="$ROOT/.github/workflows/gate.yml"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ssg_wiring.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

pass=0
fail=0
ok()  { echo "ok   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }

# ── Extract the step exactly as gate.yml declares it ─────────────────────────
python3 - "$GATE" "$WORK/step.tmpl" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
steps = doc["jobs"]["gate"]["steps"]
names = [s.get("name") for s in steps]
hits = [s for s in steps if s.get("name") == "Secret scan"]
if len(hits) != 1:
    sys.exit("expected exactly one 'Secret scan' step in gate.yml, found {}".format(len(hits)))
step = hits[0]
if names.index("Secret scan") < names.index("Junk-file gate"):
    sys.exit("'Secret scan' must run after 'Junk-file gate'")
if "secret_scan_gate.sh" not in step["run"]:
    sys.exit("'Secret scan' step does not call secret_scan_gate.sh")
open(sys.argv[2], "w").write(step["run"])
PY
ok "gate.yml has one 'Secret scan' step, after the junk gate"

# ── Which steps run, and what the job summary says (GTM-13191) ───────────────
# sim.py walks the job the way Actions does: it evaluates each step's own `if:`
# against the inputs, skips a step after an earlier failure unless its condition
# calls always(), and runs the job summary step's block with the outcomes that
# walk produced. It prints "input secret_scan type=... default=... required=...",
# one "ran <step>" line per step that ran, and one "summary <line>" per line
# written.
# Arguments after the file: name=value sets an input, fail:<step> makes a step
# fail, cancel:<step> gives it the outcome "cancelled".
cat > "$WORK/sim.py" <<'PY'
import os, re, subprocess, sys, tempfile, yaml
doc = yaml.safe_load(open(sys.argv[1]))
# YAML reads the bare key `on` as the boolean true.
declared = (doc.get("on") or doc[True])["workflow_call"]["inputs"]
inputs = {name: spec.get("default", "") for name, spec in declared.items()}
ending = {}
for arg in sys.argv[2:]:
    if arg.startswith("fail:"):
        ending[arg[5:]] = "failure"
    elif arg.startswith("cancel:"):
        ending[arg[7:]] = "cancelled"
    else:
        name, value = arg.split("=", 1)
        if name not in declared:
            sys.exit("gate.yml declares no input named " + name)
        inputs[name] = value == "true" if declared[name]["type"] == "boolean" else value
if "secret_scan" in declared:
    spec = declared["secret_scan"]
    print("input secret_scan type={} default={} required={}".format(
        spec["type"], spec.get("default"), spec.get("required", False)))

TOKEN = re.compile(r"\s*('[^']*'|\|\||&&|==|!=|[()]|[A-Za-z_][\w.-]*)")
def evaluate(cond):
    cond, out, at = cond.strip(), [], 0
    while at < len(cond):
        m = TOKEN.match(cond, at)
        if not m:
            sys.exit("cannot read the condition: " + cond)
        t, at = m.group(1), m.end()
        if t.startswith("inputs."):
            if t[7:] not in inputs:
                sys.exit("a condition names an undeclared input: " + t)
            out.append(repr(inputs[t[7:]]))
        elif t == "always":
            out.append("bool")    # always() reads as bool(), made true below
        elif t[0] == "'" or t in ("==", "!=", "(", ")"):
            out.append(t)
        elif t in ("||", "&&"):
            out.append({"||": "or", "&&": "and"}[t])
        else:
            sys.exit("unknown word in a condition: " + t)
    return bool(eval(" ".join(out).replace("bool ( )", "True"), {}))

steps = doc["jobs"]["gate"]["steps"]
unknown = set(ending) - {s.get("name") for s in steps}
if unknown:
    sys.exit("no such step: " + ", ".join(sorted(unknown)))
outcomes, failed = {}, False
for s in steps:
    cond = str(s.get("if", "'x' == 'x'"))
    if "always()" in cond and s is steps[-1]:
        names = dict(os.environ)
        for key, value in s.get("env", {}).items():
            names[key] = re.sub(r"\$\{\{ steps\.([\w-]+)\.outcome \}\}",
                                lambda m: outcomes.get(m.group(1), ""), str(value))
            if "${{" in names[key]:
                sys.exit("unsubstituted expression left in the summary step")
        if "${{" in s["run"]:
            sys.exit("the summary step's block holds an expression")
        with tempfile.NamedTemporaryFile("r") as f:
            names["GITHUB_STEP_SUMMARY"] = f.name
            subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", s["run"]],
                           env=names, check=True)
            for line in f.read().splitlines():
                print("summary " + line)
        continue
    runs = evaluate(cond) and (not failed or "always()" in cond)
    outcome = ending.get(s.get("name"), "success") if runs else "skipped"
    failed = failed or outcome in ("failure", "cancelled")
    if s.get("id"):
        outcomes[s["id"]] = outcome
    if runs:
        print("ran " + str(s.get("name")))
PY

sim() {  # sim <input or ending ...> ; sets SIM
  SIM=$(python3 "$WORK/sim.py" "$GATE" "$@" 2>&1) || SIM="$SIM
sim.py failed"
}
sim_has() {  # sim_has <label> <whole line that must be printed>
  if printf '%s\n' "$SIM" | grep -qxF -- "$2" && ! printf '%s\n' "$SIM" | grep -qxF "sim.py failed"; then
    ok "$1"
  else
    bad "$1: wanted [$2], got:"
    printf '%s\n' "$SIM" | sed 's/^/       | /'
  fi
}
sim_lacks() {  # sim_lacks <label> <whole line that must not be printed>
  if printf '%s\n' "$SIM" | grep -qxF -- "$2" || printf '%s\n' "$SIM" | grep -qxF "sim.py failed"; then
    bad "$1: did not want [$2], got:"
    printf '%s\n' "$SIM" | sed 's/^/       | /'
  else
    ok "$1"
  fi
}
sim_ran() {  # sim_ran <label> <names of every step that must have run, one per line>
  local got
  got=$(printf '%s\n' "$SIM" | sed -n 's/^ran //p')
  if [ "$got" = "$2" ]; then ok "$1"; else bad "$1: wanted [$2], got [$got]"; fi
}

# The guard.
sim tier=a
sim_has "secret_scan is an optional boolean, off by default" "input secret_scan type=boolean default=False required=False"
sim_has "guard: tier a runs the secret scan" "ran Secret scan"
sim tier=b
sim_lacks "guard: tier b without secret_scan does not run it" "ran Secret scan"
sim tier=c
sim_lacks "guard: tier c without secret_scan does not run it" "ran Secret scan"
sim tier=b secret_scan=true
sim_has "guard: tier b with secret_scan runs it" "ran Secret scan"
sim tier=c secret_scan=false
sim_lacks "guard: tier c with secret_scan false does not run it" "ran Secret scan"
sim tier=c secret_scan=true
sim_has "guard: tier c with secret_scan runs it" "ran Secret scan"

# With secret_scan left out, each tier runs exactly the steps it always did.
SETUP="Check out the calling repository
Check out the shared check scripts
Resolve the comparison base
Junk-file gate"
sim tier=a
sim_ran "tier a runs the same steps as before" "$SETUP
Secret scan
Shell gate
Settings gate
Hook smoke
Frontmatter gate"
sim tier=b "build_cmd=npm run build"
sim_ran "tier b runs the same steps as before" "$SETUP
Shell gate
Set up Node
Build"
sim tier=c
sim_ran "tier c runs the same steps as before" "$SETUP"
sim tier=c house_style=true
sim_ran "tier c with house style runs the same steps as before" "$SETUP
Check out the house-style linter
House-style gate"
sim tier=c secret_scan=true
sim_ran "tier c with secret_scan adds the secret scan and nothing else" "$SETUP
Secret scan"

# The job summary: one line, and a check counts as run only when its step
# finished, passed or failed.
sim tier=a
sim_has "summary: tier a" "summary Gate checks: junk run, secret scan run, shell run, settings run, hook run, frontmatter run, build not run, house style not run."
SUMMARY_LINES=$(printf '%s\n' "$SIM" | grep -c '^summary ' || true)
if [ "$SUMMARY_LINES" = 1 ]; then ok "summary: exactly one line"; else bad "summary: $SUMMARY_LINES lines, wanted 1"; fi
sim tier=b "build_cmd=npm run build" house_style=true
sim_has "summary: tier b with a build and house style" "summary Gate checks: junk run, secret scan not run, shell run, settings not run, hook not run, frontmatter not run, build run, house style run."
sim tier=c
sim_has "summary: tier c without secret_scan" "summary Gate checks: junk run, secret scan not run, shell not run, settings not run, hook not run, frontmatter not run, build not run, house style not run."
sim tier=c secret_scan=true
sim_has "summary: tier c with secret_scan" "summary Gate checks: junk run, secret scan run, shell not run, settings not run, hook not run, frontmatter not run, build not run, house style not run."
sim tier=a "fail:Junk-file gate"
sim_has "summary: checks skipped after an earlier failure are not run" "summary Gate checks: junk run, secret scan not run, shell not run, settings not run, hook not run, frontmatter not run, build not run, house style not run."
sim tier=a "fail:Secret scan"
sim_has "summary: a failed check counts as run" "summary Gate checks: junk run, secret scan run, shell not run, settings not run, hook not run, frontmatter not run, build not run, house style not run."
sim tier=a "cancel:Shell gate"
sim_has "summary: a cancelled check is not run" "summary Gate checks: junk run, secret scan run, shell not run, settings not run, hook not run, frontmatter not run, build not run, house style not run."
sim tier=a "fail:Check out the shared check scripts"
sim_has "summary: no check ran when the setup failed" "summary Gate checks: junk not run, secret scan not run, shell not run, settings not run, hook not run, frontmatter not run, build not run, house style not run."

render() {  # render <mode> <ref> <out>
  local mode="$1" ref="$2" out="$3"
  python3 - "$WORK/step.tmpl" "$mode" "$ref" "$out" <<'PY'
import sys
t = open(sys.argv[1]).read()
t = t.replace("${{ steps.base.outputs.mode }}", sys.argv[2])
t = t.replace("${{ steps.base.outputs.ref }}", sys.argv[3])
if "${{" in t:
    sys.exit("unsubstituted expression left in the Secret scan step")
open(sys.argv[4], "w").write(t)
PY
}

# ── Fixture: a base commit every scenario branches from ──────────────────────
FX="$WORK/repo"
mkdir -p "$FX"
git -C "$FX" init -q -b main
git -C "$FX" config user.email fixture@ci.invalid
git -C "$FX" config user.name fixture
git -C "$FX" config commit.gpgsign false
# A developer's global hooks have no business running on a throwaway fixture.
git -C "$FX" config core.hooksPath /dev/null
printf 'fixture\n' > "$FX/README.md"
printf 'to be deleted\n' > "$FX/old.txt"
# The fixture repo's OWN allowlist, read by the unchanged script at run time.
printf 'allowed.txt  # fixture: allowlisted-only case\n' > "$FX/.secret-scan-allow"
git -C "$FX" add README.md old.txt .secret-scan-allow
git -C "$FX" commit -q -m base
# The step calls .ci-workflows/scripts/..., exactly as the caller checkout lays it out.
ln -s "$ROOT" "$FX/.ci-workflows"
printf '.ci-workflows\n' >> "$FX/.git/info/exclude"

secret_line() {
  local name val
  name="DEMO_FIXTURE""_KEY"
  val="Qz7Lm2Vt9Rk4""Wp6Hn8Jc3Bd5Fg"
  printf '%s = "%s"\n' "$name" "$val"
}

scenario() {  # scenario <branch> ; resets the work tree to base on a new branch
  git -C "$FX" checkout -q -B "$1" main
}

run_step() {  # run_step <mode> <ref> ; sets RC and OUT
  render "$1" "$2" "$WORK/step.sh"
  RC=0
  OUT=$(cd "$FX" && bash --noprofile --norc -eo pipefail "$WORK/step.sh" 2>&1) || RC=$?
}

expect() {  # expect <label> <want_rc: 0|nonzero> <grep fragment>
  local label="$1" want="$2" frag="$3" rc_ok=1
  if [ "$want" = "0" ] && [ "$RC" -ne 0 ]; then rc_ok=0; fi
  if [ "$want" = "nonzero" ] && [ "$RC" -eq 0 ]; then rc_ok=0; fi
  if [ "$rc_ok" -eq 1 ] && printf '%s\n' "$OUT" | grep -qF -- "$frag"; then
    ok "$label (rc=$RC)"
  else
    bad "$label (rc=$RC, wanted $want and '$frag')"
  fi
  printf '%s\n' "$OUT" | sed 's/^/       | /'
}

# RED: the head adds a line matching the generic secret-shaped assignment detector.
scenario red
secret_line > "$FX/settings.txt"
git -C "$FX" add settings.txt && git -C "$FX" commit -q -m red
run_step diff main
expect "red: secret-shaped line fails the step" nonzero "SECRET SCAN FAILED"

# RED for a content repository (GTM-13191): with tier c and secret_scan on, the
# step is reached and a made-up password in prose fails it.
prose_line() {
  local tick word val
  tick=$(printf '\140')
  word="pass""word"
  val="Qw7v""Tr9kLm2"
  printf 'The %s is %s%s%s.\n' "$word" "$tick" "$val" "$tick"
}
scenario prose
prose_line > "$FX/notes.md"
git -C "$FX" add notes.md && git -C "$FX" commit -q -m prose
sim tier=c secret_scan=true
sim_has "red: tier c with secret_scan reaches the step" "ran Secret scan"
run_step diff main
expect "red: a password in prose fails the step" nonzero "notes.md:1  credential in prose"

# GREEN: the same fixture without that line.
scenario green
printf 'harmless = "short"\n' > "$FX/settings.txt"
git -C "$FX" add settings.txt && git -C "$FX" commit -q -m green
run_step diff main
expect "green: clean head passes 1 of 1" 0 "1 of 1 path(s) checked"

# Deletion-only head: nothing left to read, so it passes.
scenario deletion
git -C "$FX" rm -q old.txt && git -C "$FX" commit -q -m delete
run_step diff main
expect "deletion-only head passes" 0 "0 of 1 path(s) checked"

# Empty diff: head is the base.
scenario empty
run_step diff main
expect "empty diff passes" 0 "0 of 0 path(s) checked"

# Image-only head: the real script reads 0 but NAMES the skip, so it is
# accounted for and passes (round 2 narrowed this from red).
scenario image
printf 'not really an image\n' > "$FX/pixel.png"
git -C "$FX" add pixel.png && git -C "$FX" commit -q -m image
run_step diff main
expect "image-only head passes, skip named by the script" 0 "0 read plus 1 named skip(s) = 1 accounted for, of 1"

# Allowlisted-only head, allowlisted in the fixture repo's own .secret-scan-allow.
scenario allowlisted
printf 'plain text\n' > "$FX/allowed.txt"
git -C "$FX" add allowed.txt && git -C "$FX" commit -q -m allowlisted
run_step diff main
expect "allowlisted-only head passes, skip named by the script" 0 "0 read plus 1 named skip(s) = 1 accounted for, of 1"

# Both skip reasons on one ">>   skipped: N a, N b" line, plus a read path, so
# the step's comma parse runs against the real script's multi-reason output.
git -C "$FX" checkout -q -B mixed allowlisted
printf 'not really an image\n' > "$FX/pixel.png"
printf 'plain text\n' > "$FX/notes.txt"
git -C "$FX" add pixel.png notes.txt && git -C "$FX" commit -q -m mixed
run_step diff main
expect "mixed head passes, two named reasons parsed" 0 "1 read plus 2 named skip(s) = 3 accounted for, of 3"

# Real script, mixed WITH a deletion: one text file, one image, one deletion.
# Exercises M == in_scope + deleted on the script's own output.
scenario mixeddel
printf 'not really an image\n' > "$FX/pixel.png"
printf 'plain text\n' > "$FX/notes.txt"
git -C "$FX" add pixel.png notes.txt
git -C "$FX" rm -q old.txt && git -C "$FX" commit -q -m mixeddel
run_step diff main
expect "mixed head with a deletion passes, M = in_scope + deleted" 0 "= 2 accounted for, of 2 non-deletion path(s) in scope; M 3 = 2 + 1 deleted"

# Audit mode (workflow_dispatch) on the clean green tree.
git -C "$FX" checkout -q green
run_step audit ""
expect "audit mode passes on a clean tree" 0 "4 of 4 path(s) checked"

# Same-PR allowlist smuggle, real script: the head adds a secret-shaped file AND
# the allowlist line that exempts it. Every count balances, so only the
# allowlist refusal can catch it.
scenario allowsmuggle
secret_line > "$FX/settings.txt"
printf 'settings.txt  # fixture: smuggled exemption\n' >> "$FX/.secret-scan-allow"
git -C "$FX" add settings.txt .secret-scan-allow && git -C "$FX" commit -q -m allowsmuggle
run_step diff main
# Since GTM-8560 the script itself refuses this: an exemption counts only when it
# is already on the base, so the smuggled line exempts nothing and the secret is
# found. The step's own allowlist refusal stays as a second layer, and is still
# exercised below with a stub that reports an allowlisted skip.
expect "allowlist change that exempts a path in the same diff is refused" nonzero "SECRET SCAN FAILED"

# Allowlist-only change, real script: a line for a path NOT in the diff, so
# nothing in the diff is skipped as allowlisted.
scenario allowonly
printf 'unrelated.txt  # fixture: path not in this diff\n' >> "$FX/.secret-scan-allow"
git -C "$FX" add .secret-scan-allow && git -C "$FX" commit -q -m allowonly
run_step diff main
expect "allowlist-only change with no allowlisted skip passes" 0 "1 read plus 0 named skip(s) = 1 accounted for, of 1"

# ── Stubbed script: output that under-counts, without touching the real one ──
# The step refuses a script that lacks the line opening any of these rules' entries
# (GTM-13442, GTM-13450), so each stand-in holds all three unless a case says
# otherwise. They sit in a quoted heredoc sent to ":", so bash never runs them. A
# stand-in leaves a file behind when it runs, which is how a case proves that it
# never did. The copy of gate.yml beside it gets the three lines too, so a check
# that looked anywhere but in the script would find them there.
STUB="$WORK/stub"
STUB_RAN="$WORK/stub_ran"
RULE_PROSE="credential in prose"
RULE_ASSIGN="credential assignment"
RULE_TYPED="credential typed into a field"
mkdir -p "$STUB/scripts" "$STUB/.github/workflows"
cp "$GATE" "$STUB/.github/workflows/gate.yml"
printf '    ("%s",\n' "$RULE_PROSE" "$RULE_ASSIGN" "$RULE_TYPED" >> "$STUB/.github/workflows/gate.yml"
write_stub() {  # write_stub <its stdout> <rule name it holds ...>
  local out="$1" name
  shift
  rm -f "$STUB_RAN"
  {
    printf '#!/usr/bin/env bash\n'
    printf ': <<'"'"'RULES'"'"'\n'
    for name in "$@"; do printf '    ("%s",\n' "$name"; done
    printf 'RULES\n'
    printf ': > "%s"\n' "$STUB_RAN"
    printf 'cat <<'"'"'OUT'"'"'\n%s\nOUT\n' "$out"
  } > "$STUB/scripts/secret_scan_gate.sh"
  ln -sfn "$STUB" "$FX/.ci-workflows"
}
write_mention_stub() {  # write_mention_stub <its stdout> <the lines that mention the rules>
  rm -f "$STUB_RAN"
  {
    printf '#!/usr/bin/env bash\n'
    printf ': <<'"'"'RULES'"'"'\n%s\nRULES\n' "$2"
    printf ': > "%s"\n' "$STUB_RAN"
    printf 'cat <<'"'"'OUT'"'"'\n%s\nOUT\n' "$1"
  } > "$STUB/scripts/secret_scan_gate.sh"
  ln -sfn "$STUB" "$FX/.ci-workflows"
}
use_stub() {  # use_stub <stdout of the stubbed secret_scan_gate.sh>
  write_stub "$1" "$RULE_PROSE" "$RULE_ASSIGN" "$RULE_TYPED"
}
use_real() { ln -sfn "$ROOT" "$FX/.ci-workflows"; }

# A text path the script neither read nor named a reason for.
scenario unaccounted
printf 'plain text\n' > "$FX/notes.txt"
git -C "$FX" add notes.txt && git -C "$FX" commit -q -m unaccounted
use_stub ">> secret scan passed. 0 of 1 path(s) checked, mode=diff."
run_step diff main
expect "stub: an unaccounted text path is refused" nonzero "accounted for 0 (0 read, 0 skipped with a reason) of 1"

# A deletion must not cover for an unread changed path.
git -C "$FX" rm -q old.txt && git -C "$FX" commit -q -m "plus a deletion"
use_stub ">> secret scan passed. 0 of 2 path(s) checked, mode=diff.
>>   skipped: 1 deleted"
run_step diff main
expect "stub: a deletion skip does not cover an unread path" nonzero "accounted for 0 (0 read, 0 skipped with a reason) of 1"

# No summary line at all.
use_stub ">> secret scan skipped: no python3"
run_step diff main
expect "stub: a missing summary line is refused" nonzero "coverage is unknown"

# Over-count: two changed paths, a summary claiming more skips than exist.
# M is consistent (2 = 2 + 0), so only the equality check can catch it.
scenario overcount
printf 'one\n' > "$FX/a.txt"
printf 'two\n' > "$FX/b.txt"
git -C "$FX" add a.txt b.txt && git -C "$FX" commit -q -m overcount
use_stub ">> secret scan passed. 0 of 2 path(s) checked, mode=diff.
>>   skipped: 3 encrypted or binary file type"
run_step diff main
expect "stub: skips above in_scope (over-count) are refused" nonzero "over-count: accounted for 3 (0 read, 3 skipped with a reason) but only 2"

# M mismatch: coverage matches (1 read of 1), but the script's M does not.
scenario mmismatch
printf 'plain text\n' > "$FX/notes.txt"
git -C "$FX" add notes.txt && git -C "$FX" commit -q -m mmismatch
use_stub ">> secret scan passed. 1 of 5 path(s) checked, mode=diff."
run_step diff main
expect "stub: an M that is not in_scope + deleted is refused" nonzero "M mismatch: the script says 5 path(s) in scope, but this step counts 1 non-deletion plus 0 deleted = 1"

# The step's second layer: a script that DID skip a path as allowlisted, in a PR
# that changes .secret-scan-allow, is refused whatever the script concluded.
scenario allowsmugglestub
printf 'plain text\n' > "$FX/settings.txt"
printf 'settings.txt  # fixture: smuggled exemption\n' >> "$FX/.secret-scan-allow"
git -C "$FX" add settings.txt .secret-scan-allow && git -C "$FX" commit -q -m allowsmugglestub
use_stub ">> secret scan passed. 1 of 2 path(s) checked, mode=diff.
>>   skipped: 1 allowlisted in .secret-scan-allow"
run_step diff main
expect "stub: an allowlisted skip in a PR that changes the allowlist is refused" nonzero "this PR changes .secret-scan-allow and the scan skipped 1 path(s) as allowlisted"

# GTM-13442: scripts loaded from an older ref than the workflow hold none, or not
# all, of the three password rules. Each stand-in below prints the summary of a
# clean scan that adds up, so only the check for the names can refuse it.
scenario oldscripts
printf 'plain text\n' > "$FX/notes.txt"
git -C "$FX" add notes.txt && git -C "$FX" commit -q -m oldscripts
CLEAN_DIFF=">> secret scan passed. 1 of 1 path(s) checked, mode=diff."
CLEAN_AUDIT=">> secret scan passed. 4 of 4 path(s) checked, mode=audit."

refused_unscanned() {  # refused_unscanned <label> <the names the message must list>
  local label="$1" why=""
  [ "$RC" -ne 0 ] || why="the step passed"
  printf '%s\n' "$OUT" | grep -qF -- "no rule named: $2. " || why="${why:-the message does not list exactly: $2}"
  printf '%s\n' "$OUT" | grep -qF -- "Set ci_ref to the same ref as uses:" || why="${why:-the message does not say to set ci_ref}"
  [ ! -e "$STUB_RAN" ] || why="${why:+$why, and }the script was run"
  if [ -z "$why" ]; then ok "$label (rc=$RC)"; else bad "$label (rc=$RC): $why"; fi
  printf '%s\n' "$OUT" | sed 's/^/       | /'
}

# The control: with all three names the same stand-in runs and the step passes.
use_stub "$CLEAN_DIFF"
run_step diff main
expect "old scripts: a script with all three names is scanned with" 0 "1 read plus 0 named skip(s) = 1 accounted for, of 1"
if [ -e "$STUB_RAN" ]; then ok "old scripts: that stand-in left its file"; else bad "old scripts: that stand-in left no file, so the cases below prove nothing"; fi

write_stub "$CLEAN_DIFF" "$RULE_ASSIGN" "$RULE_TYPED"
run_step diff main
refused_unscanned "old scripts: no prose rule is refused before the scan" "$RULE_PROSE"
write_stub "$CLEAN_DIFF" "$RULE_PROSE" "$RULE_TYPED"
run_step diff main
refused_unscanned "old scripts: no assignment rule is refused before the scan" "$RULE_ASSIGN"
write_stub "$CLEAN_DIFF" "$RULE_PROSE" "$RULE_ASSIGN"
run_step diff main
refused_unscanned "old scripts: no typed rule is refused before the scan" "$RULE_TYPED"
write_stub "$CLEAN_DIFF"
run_step diff main
refused_unscanned "old scripts: none of the rules is refused before the scan" "$RULE_PROSE, $RULE_ASSIGN, $RULE_TYPED"
write_stub "$CLEAN_AUDIT"
run_step audit ""
refused_unscanned "old scripts: audit mode is refused before the scan too" "$RULE_PROSE, $RULE_ASSIGN, $RULE_TYPED"

# GTM-13450: a mention of a rule is not the rule. Only the line that opens its
# entry in PATTERNS counts, so neither stand-in below is scanned with.
write_mention_stub "$CLEAN_DIFF" "# $RULE_PROSE
#    (\"$RULE_ASSIGN\",
# the rule named $RULE_TYPED"
run_step diff main
refused_unscanned "mentions: names only in comments are refused before the scan" "$RULE_PROSE, $RULE_ASSIGN, $RULE_TYPED"
write_mention_stub "$CLEAN_DIFF" "VALUE_RULES = (\"$RULE_PROSE\", \"$RULE_ASSIGN\", \"$RULE_TYPED\")"
run_step diff main
refused_unscanned "mentions: names only on the VALUE_RULES line are refused before the scan" "$RULE_PROSE, $RULE_ASSIGN, $RULE_TYPED"
use_real

# GTM-8563: the summary and rest parses must not pipe into head. Under pipefail
# a sed that writes after head has exited takes SIGPIPE and fails the step.
# The shipped assignments are read out of the extracted run block, so these
# cases prove what gate.yml ships rather than a copy kept here.
SHIP_SUMMARY=$(grep -E '^[[:space:]]*summary=\$\(' "$WORK/step.tmpl" || true)
SHIP_REST=$(grep -E '^[[:space:]]*rest=\$\(' "$WORK/step.tmpl" || true)
# The pre GTM-8563 forms, verbatim: the reference the new form must equal.
OLD_SUMMARY=$(cat <<'EOF'
summary=$(printf '%s\n' "$out" | sed -n 's/^>> secret scan passed\. \([0-9][0-9]*\) of \([0-9][0-9]*\) path(s) checked.*/\1 \2/p' | head -n 1)
EOF
)
OLD_REST=$(cat <<'EOF'
rest=$(printf '%s\n' "$out" | sed -n 's/^>>   skipped: //p' | head -n 1)
EOF
)

# (c) The wired step: exactly one of each assignment, and no pipe in either.
pipe_free() {  # pipe_free <label> <shipped line>
  local label="$1" line="$2"
  if [ -z "$line" ] || [ "$(printf '%s\n' "$line" | wc -l | tr -d ' ')" -ne 1 ]; then
    bad "(c) $label: expected exactly one assignment in the run block"
  elif printf '%s' "$line" | grep -qF '|'; then
    bad "(c) $label: the shipped assignment still pipes: $line"
  else
    ok "(c) $label: one assignment in the run block, no pipe"
  fi
}
pipe_free "summary" "$SHIP_SUMMARY"
pipe_free "rest" "$SHIP_REST"
# (c) The whole run block, not only the two assignments: a `| head` on ANY line
# is the same SIGPIPE hazard under pipefail.
# block_head_pipes <file>: joins each line ending in a single `|`, in `|&` or in
# a `\` continuation (trailing whitespace allowed) with the next, repeating while
# the joined line still ends that way, then prints "<start line>:<logical line>"
# for each logical line that pipes into head. A line ending in `||` ends its
# logical line, since `||` is not a pipe. While a line is being continued, a line
# whose first non-blank character is `#` is skipped rather than joined, and the
# logical line keeps the number of the line it STARTS on. A pipe is `|` or `|&`
# not preceded by another `|`. A trailing `\` is stripped, with the whitespace
# around it, before the next line is joined, so `| \` then head reads `| head`.
# A trailing ` #...` comment is dropped from a line when what is left ends in a
# pipe, so `cmd | # note` continues onto the next line. Exit 0 found, 1 none,
# 2 or more the file could not be read, which is never a pass. No pipe between
# awk and grep, so a failed join cannot hide behind grep's "no match". The
# shipped block and the fixtures below call this same code (GTM-9636).
# Accepted gaps, because the check stays a text match:
#   1. A single-quoted `| head`, such as printf '%s\n' 'avoid | head here', is
#      still flagged. It fails closed, a false red. So is a quoted `| #` that a
#      head follows on the next line.
#   2. `| /usr/bin/head` and `| command head` are not caught. These are misses;
#      catching them would mean parsing commands.
#   3. A pipe into a group, `| ( head -n 1 )` or `| { head -n 1; }`, is not
#      caught, on one line or split. A miss, for the same reason.
#   4. Not parsed: double-quoted strings, heredocs, $'...' and escaped quotes.
block_head_pipes() {
  local src="$1" joined="$1.joined" rc=0
  [ -r "$src" ] || return 2
  awk '
    open && /^[[:space:]]*#/ { next }
    {
      line = $0; off = 0; rest = line
      while (match(rest, /[[:space:]]#/)) {
        pre = substr(line, 1, off + RSTART - 1)
        if (pre ~ /(^|[^|])\|&?[[:space:]]*$/) { line = pre; break }
        off += RSTART + RLENGTH - 1
        rest = substr(line, off + 1)
      }
      if (open) { buf = buf " " line } else { start = NR; buf = line; open = 1 }
    }
    buf ~ /\\[[:space:]]*$/ { sub(/[[:space:]]*\\[[:space:]]*$/, "", buf); next }
    buf ~ /(^|[^|])\|&?[[:space:]]*$/ { next }
    { print start ":" buf; buf = ""; open = 0 }
    END { if (open) print start ":" buf }
  ' "$src" > "$joined" || return 2
  grep -E '(^|[^|])\|&?[[:space:]]*head([[:space:]]|$)' "$joined" || rc=$?
  return "$rc"
}
block_rc=0
block_heads=$(block_head_pipes "$WORK/step.tmpl") || block_rc=$?
if [ "$block_rc" -eq 1 ]; then
  ok "(c) block: no | head on any line of the Secret scan run block"
elif [ "$block_rc" -eq 0 ]; then
  bad "(c) block: $(printf '%s\n' "$block_heads" | wc -l | tr -d ' ') logical line(s) of the Secret scan run block pipe into head (start line:text, numbered within the block):"
  printf '%s\n' "$block_heads" | sed 's/^/       | /'
else
  bad "(c) block: could not read the extracted run block (exit $block_rc)"
fi
# The same function must find a pipe into head split across lines, by a pipe at
# the end of one line or a backslash continuation, and name the line it starts on.
# It must also find `|&` into head, and a split pipe with a comment line between
# the trailing `|` and head (GTM-9636).
SPLIT="$WORK/split_pipe"
mkdir -p "$SPLIT"
printf '%s\n' 'produce_output |' '  head -n 1' > "$SPLIT/pipe_at_line_end"
printf '%s\n' 'produce_output \' '  | head -n 1' > "$SPLIT/backslash_continuation"
printf '%s\n' 'produce_output |& head -n 1' > "$SPLIT/pipe_amp"
printf '%s\n' 'produce_output |' '  # note' '  head -n 1' > "$SPLIT/comment_between"
printf '%s\n' 'produce_output | \' '  head -n 1' > "$SPLIT/pipe_backslash"
printf '%s\n' 'produce_output | # note' '  head -n 1' > "$SPLIT/pipe_trailing_comment"
for name in pipe_at_line_end backslash_continuation pipe_amp comment_between pipe_backslash pipe_trailing_comment; do
  split_rc=0
  split_found=$(block_head_pipes "$SPLIT/$name") || split_rc=$?
  if [ "$split_rc" -eq 0 ] && [ "$(printf '%s\n' "$split_found" | wc -l | tr -d ' ')" -eq 1 ] && [ "${split_found%%:*}" = 1 ]; then
    ok "(c) split fixture $name: found, starting on line 1: $split_found"
  else
    bad "(c) split fixture $name: wanted one match starting on line 1, got exit $split_rc and [$split_found]"
  fi
done
# `||` is not a pipe, on one line or split after it, so neither may be flagged.
printf '%s\n' 'scan || head -n 1 fallback.txt' > "$SPLIT/or_same_line"
printf '%s\n' 'scan ||' '  head -n 1 fallback.txt' > "$SPLIT/or_split"
for name in or_same_line or_split; do
  quiet_rc=0
  quiet_found=$(block_head_pipes "$SPLIT/$name") || quiet_rc=$?
  if [ "$quiet_rc" -eq 1 ] && [ -z "$quiet_found" ]; then
    ok "(c) quiet fixture $name: || is not a pipe, nothing found"
  else
    bad "(c) quiet fixture $name: wanted exit 1 and no output, got exit $quiet_rc and [$quiet_found]"
  fi
done
shipped_is_new() {
  case "$SHIP_SUMMARY$SHIP_REST" in *'|'*) return 1 ;; esac
  [ -n "$SHIP_SUMMARY" ] && [ -n "$SHIP_REST" ]
}

# Evaluates one assignment line against the contents of a file, in a fresh bash,
# and prints "<exit status of the assignment>|<value>".
assign() {  # assign <pipefail on|off> <assignment line> <var name> <input file>
  bash --noprofile --norc -c '
    if [ "$1" = on ]; then set -o pipefail; fi
    out=$(cat "$4")
    eval "$2"
    rc=$?
    printf "%s|%s" "$rc" "${!3}"' _ "$@"
}

# (a) Equivalence: the shipped form yields the old form's values, byte for byte,
# on small inputs the old form handles without SIGPIPE.
S1='>> secret scan passed. 7 of 9 path(s) checked, mode=diff.'
S2='>> secret scan passed. 3 of 4 path(s) checked, mode=audit.'
K1='>>   skipped: 2 deleted, 1 encrypted or binary file type'
K2='>>   skipped: 5 allowlisted in .secret-scan-allow'
EQ="$WORK/eq"
mkdir -p "$EQ"
printf '%s\n' "$S1" > "$EQ/summary_line_1"
printf '%s\n' "noise" "$S1" "more noise" > "$EQ/summary_after_others"
printf '%s\n' ">> secret scan skipped: no python3" "$K1" > "$EQ/no_summary"
printf '%s\n' "$S1" "$S2" > "$EQ/two_summaries"
printf '%s\n' "$S1" "noise" "$K1" > "$EQ/skipped_after_summary"
printf '%s\n' "$S1" "noise" > "$EQ/no_skipped"
printf '%s\n' "$S1" "$K1" "noise" "$K2" > "$EQ/two_skipped"
: > "$EQ/empty"
for name in summary_line_1 summary_after_others no_summary two_summaries skipped_after_summary no_skipped two_skipped empty; do
  if ! shipped_is_new; then
    bad "(a) $name: gate.yml still ships the piped form, so there is no new form to compare"
    continue
  fi
  os=$(assign off "$OLD_SUMMARY" summary "$EQ/$name")
  ns=$(assign off "$SHIP_SUMMARY" summary "$EQ/$name")
  orr=$(assign off "$OLD_REST" rest "$EQ/$name")
  nr=$(assign off "$SHIP_REST" rest "$EQ/$name")
  if [ "$os" = "$ns" ] && [ "$orr" = "$nr" ]; then
    ok "(a) $name: summary [$ns] and rest [$nr] equal the old form"
  else
    bad "(a) $name: summary old [$os] new [$ns], rest old [$orr] new [$nr]"
  fi
done

# (b) The SIGPIPE drill under pipefail on about 1.5 MB of output, summary on
# line 1 and the skipped line on line 2. Only "repeated" can make the old form
# misfire: its padding is further summary and skipped lines, which keep matching
# after the first, so the old form's sed keeps writing after head has exited.
# "filler" is a control: its padding matches neither parse, and sed writes only
# matching lines, so it shows that size alone does not misfire. The old form's
# exit statuses are asserted on "repeated" (at least 1 failure in 20 runs) and
# only reported on "filler". The failing status is 141 (SIGPIPE) on macOS and 4
# (a sed write error) on the ubuntu-24.04 runner's GNU sed. The shipped form
# must exit 0 with the first match on all 20 runs of both inputs.
DR="$WORK/drill"
mkdir -p "$DR"
{
  printf '%s\n' "$S1" "$K1"
  i=0
  while [ "$i" -lt 22000 ]; do
    printf '>>   filler line %05d, matched by neither parse, padding the output\n' "$i"
    i=$((i + 1))
  done
} > "$DR/filler"
{
  printf '%s\n' "$S1" "$K1"
  i=0
  while [ "$i" -lt 14000 ]; do
    printf '%s\n' "$S2" "$K2"
    i=$((i + 1))
  done
} > "$DR/repeated"
for name in filler repeated; do
  bytes=$(wc -c < "$DR/$name" | tr -d ' ')
  old_bad=0
  old_codes=""
  new_bad=0
  new_codes=""
  run=0
  while [ "$run" -lt 20 ]; do
    os=$(assign on "$OLD_SUMMARY" summary "$DR/$name")
    orr=$(assign on "$OLD_REST" rest "$DR/$name")
    if [ "${os%%|*}" != 0 ] || [ "${orr%%|*}" != 0 ]; then old_bad=$((old_bad + 1)); fi
    old_codes="$old_codes ${os%%|*}/${orr%%|*}"
    ns=$(assign on "$SHIP_SUMMARY" summary "$DR/$name")
    nr=$(assign on "$SHIP_REST" rest "$DR/$name")
    if [ "$ns" != "0|7 9" ] || [ "$nr" != "0|2 deleted, 1 encrypted or binary file type" ]; then new_bad=$((new_bad + 1)); fi
    new_codes="$new_codes ${ns%%|*}/${nr%%|*}"
    run=$((run + 1))
  done
  echo "       | drill $name ($bytes bytes): old form failed $old_bad of 20 runs; summary/rest exit codes:$old_codes"
  echo "       | drill $name ($bytes bytes): shipped form failed $new_bad of 20 runs; summary/rest exit codes:$new_codes"
  if [ "$new_bad" -eq 0 ]; then
    ok "(b) $name drill: shipped form exits 0 with the first match on 20 of 20 runs under pipefail"
  else
    bad "(b) $name drill: shipped form failed $new_bad of 20 runs under pipefail"
  fi
  if [ "$name" = repeated ]; then
    if [ "$old_bad" -ge 1 ]; then
      ok "(b) repeated drill: old form failed $old_bad of 20 runs under pipefail"
    else
      bad "(b) repeated drill: the old form never failed in 20 runs under pipefail, so this drill cannot tell the forms apart"
    fi
  fi
done

echo ""
echo "gate secret-scan wiring: ${pass} passed, ${fail} failed, of $((pass + fail))."
[ "$fail" -eq 0 ]
