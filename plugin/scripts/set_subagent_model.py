"""Pin or clear the specialist model in the plugin's ``-auto`` profiles.

The ``-auto`` preset profiles ship without a ``model:`` field, so they resolve
to the session's default subagent model (the user's ``agent.subagent_model``
config, else the team's admin-pinned or router-selected default). The usual way to set the pin is ``sec_review.py init --subagent-model
<alias>`` — a review-invocation parameter that also selects the ``auto``
preset; the driver imports this module's frontmatter helpers. This script
remains the inspection/reset command (``--show``/``--clear``) and can set
the pin out-of-band. ``--clear`` removes the pin and restores default
resolution.

Resolution order for the ``auto`` preset is: pinned ``-auto`` profile model,
then ``agent.subagent_model``, then the team default subagent model.

The edit lives in the installed copy of the plugin — re-run this command after
a plugin update replaces the profile files.

Usage:
    python set_subagent_model.py --model opus
    python set_subagent_model.py --clear
    python set_subagent_model.py --show
    python set_subagent_model.py --model sonnet --plugin-root /path/to/plugin
"""

import argparse
import json
import re
import sys
from pathlib import Path

AUTO_PROFILES = (
    "discovery-subagent-auto",
    "threat-model-subagent-auto",
    "threat-model-qa-subagent-auto",
    "report-qa-subagent-auto",
)

# Devin model aliases are lowercase family names, tiers and versions
# (swe-2-high, swe-1-6-fast, opus, gpt-5, ...). The list is not validated
# against a fixed set — model aliases churn faster than plugin releases —
# but the shape is constrained to keep the frontmatter write well-formed.
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
MODEL_LINE_RE = re.compile(r"^model:\s*")


def _fail(msg: str) -> int:
    print(f"[set_subagent_model] {msg}", file=sys.stderr)
    return 2


def _split_frontmatter(text: str) -> tuple[list[str], list[str]]:
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        raise ValueError("file does not start with a YAML frontmatter block")
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return lines[1:i], lines[i + 1:]
    raise ValueError("frontmatter block is not closed with a '---' line")


def _read_model(text: str) -> str | None:
    fm, _ = _split_frontmatter(text)
    for line in fm:
        if MODEL_LINE_RE.match(line):
            return line.split(":", 1)[1].strip() or None
    return None


def _write_model(path: Path, model: str | None) -> None:
    text = path.read_text(encoding="utf-8")
    fm, body = _split_frontmatter(text)
    out: list[str] = []
    written = False
    for line in fm:
        if MODEL_LINE_RE.match(line):
            if model is not None and not written:
                out.append(f"model: {model}")
                written = True
            continue  # drop the old pin (and any duplicate model lines)
        if model is not None and not written and line.startswith("max-nesting:"):
            out.append(f"model: {model}")
            written = True
        out.append(line)
    if model is not None and not written:
        out.append(f"model: {model}")
    path.write_text(
        "---\n" + "\n".join(out) + "\n---\n" + "\n".join(body),
        encoding="utf-8")


def _profiles(plugin_root: Path) -> dict[str, Path]:
    agents = plugin_root / "agents"
    return {name: agents / f"{name}.md" for name in AUTO_PROFILES}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="set_subagent_model.py",
        description=__doc__.split("\n")[0])
    action = ap.add_mutually_exclusive_group()
    action.add_argument("--model", metavar="<alias>",
                        help="pin this model into every -auto profile")
    action.add_argument("--clear", action="store_true",
                        help="remove the pin; profiles resolve to the default "
                             "subagent model again")
    action.add_argument("--show", action="store_true",
                        help="report the current pin (default action)")
    ap.add_argument("--plugin-root", default=None,
                    help="plugin root containing agents/ (default: the "
                         "directory above this script)")
    args = ap.parse_args(argv)

    plugin_root = (Path(args.plugin_root).expanduser().resolve()
                   if args.plugin_root
                   else Path(__file__).resolve().parent.parent)
    profiles = _profiles(plugin_root)
    missing = [n for n, p in profiles.items() if not p.is_file()]
    if missing:
        return _fail(f"auto profile(s) not found under {plugin_root}/agents: "
                     f"{missing}")

    if args.model is not None and not MODEL_RE.match(args.model):
        return _fail(f"invalid model alias '{args.model}' — expected a Devin "
                     "model name such as opus, sonnet, gpt-5 or swe-2-high")

    if args.model is None and not args.clear:
        # --show (explicit or default)
        print(json.dumps(
            {"profiles": {n: _read_model(p.read_text(encoding="utf-8"))
                          for n, p in profiles.items()}},
            indent=2))
        return 0

    for name, path in profiles.items():
        _write_model(path, args.model)
    result = {n: _read_model(p.read_text(encoding="utf-8"))
              for n, p in profiles.items()}
    print(json.dumps({"updated": args.model is not None, "profiles": result},
                     indent=2))
    if args.model is not None:
        print(f"[set_subagent_model] pinned '{args.model}' into "
              f"{len(profiles)} -auto profiles; run reviews with "
              "--model-preset auto to use it", file=sys.stderr)
    else:
        print("[set_subagent_model] pin cleared; -auto profiles resolve to "
              "the default subagent model again", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
