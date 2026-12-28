"""Write policy/contracts/<tool>.json from the tool's own rules (plan step 22.2). Needs PyYAML for Semgrep.

    uv run --with pyyaml python benchmark/oracle/make_contracts.py --work DIR      # DIR: the oracle's work folder

Bandit: its block lists (calls, imports) and shell function lists are read from the installed package; the other checks
are Python code, so their conditions are written below, one per check id, and the generator fails when the installed
version has a check id that is missing here. Semgrep: every condition comes from the rule's patterns: the names and
string contents a match needs. Metavariables, keywords and types are dropped and regular expressions on metavariables lose their
anchors, which only makes a condition easier to meet.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "policy" / "contracts"
JS = [".js", ".jsx", ".mjs", ".ts", ".tsx"]

W = lambda *w: ["or", *[["w", x] for x in w]]  # noqa: E731
RE = lambda x: ["re", x]  # noqa: E731
# bandit's RE_CANDIDATES (a name that is one of these words, or has one between underscores), minus the keyword `pass`
PASS = ["and", RE(r"(?i)(?<![A-Za-z0-9])(pas+wo?r?d|passphrase|pass(?!\s*($|\n|#))|pwd|token|secrete?)(?![A-Za-z0-9])"), RE("['\"]")]
BANDIT = {   # check id -> condition, from bandit/plugins/*.py of the pinned version
    "B101": W("assert"), "B102": W("exec"), "B103": W("chmod"), "B104": RE(r"0\.0\.0\.0|['\"]::['\"]"),
    "B105": PASS, "B106": PASS, "B107": PASS, "B108": RE(r"/tmp|/var/tmp|/dev/shm"),
    "B110": ["and", W("except"), W("pass")], "B112": ["and", W("except"), W("continue")],
    "B113": W("requests", "httpx"), "B201": ["and", W("run"), W("debug")], "B202": W("extractall"),
    "B324": W("hashlib", "crypt"), "B501": W("verify"), "B502": RE(r"SSLv|TLSv"), "B503": RE(r"SSLv|TLSv"),
    "B504": W("wrap_socket"), "B505": W("generate_private_key", "generate"), "B506": ["and", W("yaml"), W("load")],
    "B507": W("set_missing_host_key_policy"), "B508": W("CommunityData"), "B509": W("UsmUserData"),
    "B601": W("exec_command", "invoke_shell", "paramiko"), "B608": RE(r"(?is)select\s.*from\b|delete\s+from\b|insert\s+into\b.*values|update\s.*set\b"),
    "B610": W("extra"), "B611": W("RawSQL"), "B612": W("listen"), "B613": RE("[\u200b-\u200f\u202a-\u202e\u2060-\u2069]"),
    "B614": ["and", W("torch"), W("load", "load_state_dict", "save")],
    "B615": W("from_pretrained", "load_dataset", "hf_hub_download", "snapshot_download"),
    "B701": W("Environment"), "B702": W("Template"), "B703": RE(r"mark_safe|SafeText|SafeString|SafeUnicode|SafeBytes"),
    "B704": W("Markup"),
}
READ_BANDIT = r"""
import json, re, bandit, pathlib
from bandit.blacklists import calls, imports
from bandit.plugins import injection_shell
root = pathlib.Path(bandit.__file__).parent / "plugins"
ids = sorted({m for f in root.glob("*.py") for m in re.findall(r'test_id\("(B\d+)"\)', f.read_text())})
lists = {}
for mod in (calls, imports):
    for items in mod.gen_blacklist().values():
        for i in items:
            lists.setdefault(i["id"], []).extend(i["qualnames"])
print(json.dumps({"version": bandit.__version__, "plugins": ids, "lists": lists, "shell": injection_shell.gen_config("shell_injection")}))
"""


def bandit_contract(version: str) -> dict:
    r = subprocess.run(["uvx", "--from", f"bandit=={version}", "python", "-c", READ_BANDIT], capture_output=True, text=True)
    d = json.loads(r.stdout)
    rules = {k: ["or", *[["and", *[["w", p] for p in q.split(".") if p != "*" and p]] for q in sorted(set(v))]]
             for k, v in d["lists"].items()}
    names = lambda key: ["or", *[["and", *[["w", p] for p in q.split(".")]] for q in d["shell"][key]]]  # noqa: E731
    rules |= {"B602": names("subprocess"), "B603": names("subprocess"), "B604": W("shell"), "B605": names("shell"),
              "B606": names("no_shell"), "B607": ["or", names("subprocess"), names("shell"), names("no_shell")],
              "B609": ["or", names("subprocess"), names("shell")]}
    rules |= BANDIT
    missing = set(d["plugins"]) - set(rules)
    if missing:
        raise SystemExit(f"error: bandit {version} has checks without a condition: {sorted(missing)}")
    return {"tool": "bandit", "version": d["version"], "extensions": [".py"],
            "rules": [{"id": k, "ext": [".py"], "at": rules[k]} for k in sorted(rules)]}


KEYWORDS = set("""and as assert async await break case catch class const continue def default del delete do elif else enum
except export extends False finally for from function global if implements import in instanceof interface is lambda let new None
nonlocal not null of or pass private protected public raise readonly return static super switch this throw True true false try
type typeof undefined var void while with yield require module exports constructor any string number boolean f r b u""".split())
LANG = {"python": [".py"], "javascript": JS, "js": JS, "typescript": JS, "ts": JS, "regex": [".py", *JS], "generic": [".py", *JS]}


FSTRING = ["re", r"\b(?:[rR]?[fF]|[fF][rR])['\"]"]
QUOTE = ["re", "['\"`]"]


def call(name: str) -> list:
    """A call of this name: `x.f(`, an imported `f(`, `f?.(`, `f<T>(`, a tagged template f`...`, or an import under a new name."""
    return ["re", rf"\b(?:{name})(?:\s*(?:\?\.)?\s*[(<`]|\s+as\s)"]


def words(pattern: str) -> list:
    """What code must contain to match this pattern: names, string contents and a few unmistakable symbols."""
    p = re.sub(r"\(\s*\$[A-Z_0-9.]+\s*:[^)]*\)", " ", pattern)          # typed metavariable: the type may be inferred
    out: list = [usable(loosen(m)) for m in re.findall(r"['\"`]=~/(.*?)/[a-z]*['\"`]", p, re.S)]
    p = re.sub(r"(['\"`])=~/.*?/[a-z]*\1", " ", p, flags=re.S)             # a string given as a regular expression
    if re.search(r"\$\(", p):
        out.append(["re", r"\$\s*\("])
    if re.search(r"(?<![\w$])[rR]?[fF]['\"]", p):
        out.append(FSTRING)
    if re.search(r"[\w\])]\[(?!\])", p):                                  # an index: x[y]
        out.append(["re", r"[\w$\])]\s*(?:\?\.)?\s*\[\s*(?![\s\]" + (r"'\"\d" if RULE["variable_index"] else "") + "])"])
    code = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", " '' ", p, flags=re.S)
    if "''" in code:
        out.append(QUOTE)
    for symbol in ("+", "%"):
        if symbol in code:
            out.append(["or", ["re", re.escape(symbol)], FSTRING, ["re", "`"]])   # "a" + x also matches f"a{x}"
    loop = re.match(r"\s*(for|while)\s*\(", code)
    if loop:
        out.append(["w", loop[1]])
    if re.search(r"\brequire\b", code):
        out.append(["re", r"\brequire\b" if re.search(r"require\((?!\s*'')", code) else r"\b(require|import)\b"])
    for name in re.findall(r"(?:\$[A-Z_0-9]+|'')\.([A-Za-z_]\w*)\(", code):      # a method call on any object
        out.append(call(name))
    p = re.sub(r"\$\.{0,3}[A-Z_][A-Z_0-9]*\b|\$_\b", " ", p)
    p = re.sub(r"\\[nrtbx]", " ", p)
    out += [["w", w] for w in sorted({w for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", p) if w not in KEYWORDS and w != "_"})]
    return [x for x in out if x is not True]


def generic(n) -> object:
    """Patterns in Semgrep's generic (text) mode: names and runs of symbols, with any spacing."""
    if isinstance(n, str):
        t = re.sub(r"<\.\.\.|\.\.\.>|\$\.{0,3}[A-Z_][A-Z_0-9]*\b|\.\.\.", " ", n)
        out = [["w", w] for w in sorted(set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", t)))]
        return both(out + [["re", r"\s*".join(map(re.escape, run))] for run in sorted(set(re.findall(r"[^\w\s]{2,}|[<=%{]", t)))])
    if isinstance(n, list):
        return both([generic(x) for x in n])
    parts = []
    for k, v in n.items():
        if k in ("pattern", "patterns", "pattern-inside"):
            parts.append(generic(v))
        elif k == "pattern-either":
            parts.append(either([generic(x) for x in v]))
        elif k == "pattern-regex":
            parts.append(usable(v.strip()))
        elif k == "metavariable-regex":
            parts.append(usable(loosen(v["regex"])))
        elif k == "metavariable-pattern":
            parts.append(generic({x: y for x, y in v.items() if x not in ("metavariable", "language")}))
    return both(parts)


def both(items: list) -> object:
    items = [i for i in items if i is not True]
    return True if not items else items[0] if len(items) == 1 else ["and", *items]


def either(items: list) -> object:
    return True if not items or any(i is True for i in items) else items[0] if len(items) == 1 else ["or", *items]


def usable(rx: str) -> object:
    try:
        re.compile(rx)
        return ["re", rx]
    except re.error:
        return True


def loosen(rx: str) -> str:
    """The regular expression as something to search for in code: no anchors, its (?i) flags in front (Python wants them there)."""
    rx = rx.strip()
    flags = "".join(sorted(set("".join(re.findall(r"\(\?([ims]+)\)", rx)))))
    rx = re.sub(r"\(\?[ims]+\)", "", rx)
    rx = re.sub(r"^\\b|\\[AZz]", "", rx)
    return (f"(?{flags})" if flags else "") + re.sub(r"(?<![\\\[])[\^$]", "", rx)


def named(v: dict) -> object:
    """metavariable-regex: what the metavariable holds is somewhere in the code; a method name is there as a call."""
    rx, mv = v["regex"].strip(), re.escape(v["metavariable"])
    uses = re.findall(r"(\.?)" + mv + r"\b(\(?)", RULE["text"])
    if re.fullmatch(r"\^\(?[\w|]+\)?\$", rx) and uses and all(u in ((".", "("), ("", "")) for u in uses) and (".", "(") in uses \
            and RULE["text"].count(v["metavariable"]) <= 1 + sum(u == (".", "(") for u in uses):
        return call(rx.strip("^$"))
    return usable(loosen(rx))


RULE = {"text": "", "variable_index": False}      # the rule being read: its text, and whether it leaves out x["literal"]


def cond(n, inside: bool = True) -> object:
    """The positive condition of one pattern object; anything unknown or negative adds nothing. inside=False leaves out
    what may be elsewhere in the function (pattern-inside)."""
    if isinstance(n, str):
        return both(words(n))
    if isinstance(n, list):
        return both([cond(x, inside) for x in n])
    parts = []
    for k, v in n.items():
        if k in ("pattern", "patterns", "all") or k in ("pattern-inside", "inside") and inside:
            parts.append(cond(v, inside))
        elif k in ("pattern-either", "any"):
            parts.append(either([cond(x, inside) for x in v]))
        elif k in ("pattern-regex", "regex") and isinstance(v, str):
            parts.append(usable(v.strip()))
        elif k == "metavariable-regex":            # what the metavariable holds is somewhere in the code
            parts.append(named(v))
        elif k == "metavariable-pattern":
            rest = {x: y for x, y in v.items() if x not in ("metavariable", "language")}
            parts.append(generic(rest) if v.get("language") in ("generic", "regex") else cond(rest))
    return both(parts)


def semgrep_rule(r: dict) -> dict | None:
    ext = sorted({e for lang in r["languages"] for e in LANG.get(lang.lower(), [])})
    if not ext:
        return None
    only = (r.get("paths") or {}).get("include")
    if only:                                    # rules for templates and other files the contract does not cover
        ext = [e for e in ext if any(p.endswith(e) or "." not in p.rsplit("/", 1)[-1] or p.endswith("*") for p in only)]
        if not ext:
            return None
    RULE["text"] = json.dumps({k: v for k, v in r.items() if k.startswith("pattern")})
    RULE["variable_index"] = '"pattern-not": "\\"...\\"' in RULE["text"]
    out = {"id": r["id"], "ext": ext}
    keys = {k for k in r if k.startswith("pattern") or k in ("match", "taint")}
    if r.get("mode") == "taint":
        sides = [[cond(x) for x in r.get(k) or []] for k in ("pattern-sources", "pattern-sinks")]
        out["if"] = both([either(s) for s in sides])
        out["at"] = either([cond(x, False) for x in r.get("pattern-sinks") or []])
    elif set(r["languages"]) <= {"regex", "generic"} and keys == {"pattern-regex"} and usable(r["pattern-regex"]) is not True:
        out["text"] = [r["pattern-regex"]]
    elif set(r["languages"]) <= {"regex", "generic"}:
        out["at"] = generic({k: r[k] for k in keys})
    elif r.get("mode", "search") == "search":
        n = r["match"] if "match" in r else {k: r[k] for k in keys}
        out["if"], out["at"] = cond(n), cond(n, False)
    else:
        out["if"] = out["at"] = True
    return out


def semgrep_contract(version: str, folder: Path) -> dict:
    import yaml
    rules = []
    for f in sorted(folder.rglob("*.y*ml")):
        for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]:
            x = semgrep_rule(r)
            if x:
                rules.append(x)
    return {"tool": "semgrep", "version": version, "extensions": [".py", *JS], "constants": True,
            "rules": sorted(rules, key=lambda x: x["id"])}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work", type=Path, required=True)
    a = ap.parse_args()
    sel = tomllib.loads((HERE / "selection.toml").read_text(encoding="utf-8"))
    folder = a.work / f"rules-{sel['semgrep_rules_commit'][:10]}"
    OUT.mkdir(exist_ok=True)
    for c in (bandit_contract(sel["bandit"]), semgrep_contract(sel["semgrep"], folder)):
        lines = ",\n  ".join(json.dumps(r) for r in c["rules"])
        head = json.dumps({k: v for k, v in c.items() if k != "rules"})[:-1]
        (OUT / f"{c['tool']}.json").write_text(f"{head}, \"rules\": [\n  {lines}\n]}}\n", encoding="utf-8")
        print(c["tool"], c["version"], len(c["rules"]), "rules,", sum(r.get("at") is True for r in c["rules"]), "without a condition")


if __name__ == "__main__":
    main()
