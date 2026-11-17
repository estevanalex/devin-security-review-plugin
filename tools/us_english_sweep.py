#!/usr/bin/env python3
"""One-shot US-English spelling sweep for prose in this repository.

Scope: comments, docstrings and string literals in ``*.py`` files (via
tokenize, so identifiers are never touched), and whole-file content for
other text files (``*.md``, ``*.json``, ``*.txt``, ``*.yaml``, ...).

Contract/protected tokens are swapped for sentinels before matching and
restored afterwards (currently only the defect-class ID
``authorisation-other``, which is frozen vocabulary and must not change).

Usage:
    python tools/us_english_sweep.py --dry-run     # report only
    python tools/us_english_sweep.py --apply       # rewrite files
"""

from __future__ import annotations

import argparse
import io
import os
import re
import sys
import tokenize
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    "dist", "build", "evaluation", ".idea", ".vscode",
}

SKIP_FILES = {"us_english_sweep.py"}

BINARY_EXTS = {
    ".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".jar", ".class",
    ".o", ".so", ".dll", ".exe", ".bin", ".dat", ".db", ".sqlite",
    ".wasm", ".map", ".min.js", ".lock",
}

PROTECTED = ["authorisation-other"]
_SENTINEL = "__SECREVIEWSWEEPProt0__"

MAPPING: dict[str, str] = {
    # -our -> -or
    "artefact": "artifact", "artefacts": "artifacts",
    "behaviour": "behavior", "behaviours": "behaviors",
    "behavioural": "behavioral",
    "colour": "color", "colours": "colors", "coloured": "colored",
    "colouring": "coloring",
    "favour": "favor", "favours": "favors", "favoured": "favored",
    "favouring": "favoring", "favourite": "favorite",
    "favourites": "favorites", "favourable": "favorable",
    "favourably": "favorably",
    "honour": "honor", "honours": "honors", "honoured": "honored",
    "honouring": "honoring", "honourable": "honorable",
    "honourably": "honorably",
    "labour": "labor", "labours": "labors", "laboured": "labored",
    "labouring": "laboring",
    "neighbour": "neighbor", "neighbours": "neighbors",
    "neighbouring": "neighboring",
    "flavour": "flavor", "flavours": "flavors", "flavoured": "flavored",
    "flavouring": "flavoring",
    "harbour": "harbor", "harbours": "harbors", "harboured": "harbored",
    "harbouring": "harboring",
    "endeavour": "endeavor", "endeavours": "endeavors",
    "endeavoured": "endeavored", "endeavouring": "endeavoring",
    "humour": "humor", "humours": "humors", "humoured": "humored",
    "humouring": "humoring",
    "rigour": "rigor", "rigours": "rigors", "vigour": "vigor",
    "tumour": "tumor", "tumours": "tumors",
    "rumour": "rumor", "rumours": "rumors",
    "saviour": "savior", "saviours": "saviors",
    "odour": "odor", "odours": "odors", "odourless": "odorless",
    "parlour": "parlor",
    "sulphur": "sulfur", "sulphuric": "sulfuric",
    "sulphate": "sulfate", "sulphates": "sulfates",
    "manoeuvre": "maneuver", "manoeuvres": "maneuvers",
    "manoeuvred": "maneuvered", "manoeuvring": "maneuvering",
    "sceptic": "skeptic", "sceptics": "skeptics",
    "sceptical": "skeptical", "scepticism": "skepticism",
    "sceptically": "skeptically",
    "calibre": "caliber", "calibres": "calibers",
    "meagre": "meager", "sombre": "somber", "ochre": "ocher",
    "louvre": "louver", "sepulchre": "sepulcher",
    "sabre": "saber", "sabres": "sabers", "spectre": "specter",
    # -re -> -er
    "centre": "center", "centres": "centers", "centred": "centered",
    "centring": "centering", "epicentre": "epicenter",
    "fibre": "fiber", "fibres": "fibers",
    "litre": "liter", "litres": "liters",
    "millilitre": "milliliter", "millilitres": "milliliters",
    "centilitre": "centiliter", "decilitre": "deciliter",
    "metre": "meter", "metres": "meters",
    "kilometre": "kilometer", "kilometres": "kilometers",
    "centimetre": "centimeter", "centimetres": "centimeters",
    "millimetre": "millimeter", "millimetres": "millimeters",
    "diametre": "diameter",
    "theatre": "theater", "theatres": "theaters",
    # -ce -> -se
    "defence": "defense", "defences": "defenses",
    "defenceless": "defenseless",
    "offence": "offense", "offences": "offenses",
    "pretence": "pretense", "pretences": "pretenses",
    "licence": "license", "licences": "licenses",
    "licenced": "licensed", "licencing": "licensing",
    # misc
    "programme": "program", "programmes": "programs",
    "whilst": "while", "amongst": "among",
    "learnt": "learned", "spelt": "spelled",
    "grey": "gray", "greys": "grays",
    "tyre": "tire", "tyres": "tires", "kerb": "curb",
    "aluminium": "aluminum",
    "mould": "mold", "moulds": "molds", "moulded": "molded",
    "moulding": "molding",
    "plough": "plow", "ploughs": "plows", "ploughed": "plowed",
    "ploughing": "plowing",
    "draught": "draft", "draughts": "drafts",
    "cheque": "check", "cheques": "checks",
    "storey": "story", "storeys": "stories",
    "moustache": "mustache", "pyjamas": "pajamas",
    "encyclopaedia": "encyclopedia", "mediaeval": "medieval",
    "paediatric": "pediatric", "paediatrics": "pediatrics",
    "practise": "practice", "practised": "practiced",
    "practising": "practicing",
    "judgement": "judgment", "judgements": "judgments",
    # doubled consonants
    "cancelled": "canceled", "cancelling": "canceling",
    "signalled": "signaled", "signalling": "signaling",
    "modelling": "modeling", "modelled": "modeled",
    "modeller": "modeler", "modellers": "modelers",
    "labelled": "labeled", "labelling": "labeling",
    "travelled": "traveled", "travelling": "traveling",
    "fuelled": "fueled", "fuelling": "fueling",
    "marvellous": "marvelous",
    "quarrelled": "quarreled", "quarrelling": "quarreling",
    "levelling": "leveling", "levelled": "leveled",
    "focussed": "focused", "focussing": "focusing",
    "enrol": "enroll", "enrols": "enrolls",
    "enrolment": "enrollment", "enrolments": "enrollments",
    "fulfil": "fulfill", "fulfils": "fulfills",
    "fulfilment": "fulfillment", "fulfilments": "fulfillments",
    "skilful": "skillful", "skilfully": "skillfully",
    "wilful": "willful", "wilfully": "willfully",
    "distil": "distill", "distils": "distills",
    "instil": "instill", "instils": "instills",
    "catalogue": "catalog", "catalogues": "catalogs",
    "catalogued": "cataloged", "cataloguing": "cataloging",
}

# -ise -> -ize verbs and -isation -> -ization nouns (explicit list only;
# words identical in both varieties are never mapped).
_ISE = """
analyse analyze analysing analyzing
analysed analyzed
normalise normalize normalised normalized normalises normalizes normalising normalizing normalisation normalization normalisations normalizations
visualise visualize visualised visualized visualises visualizes visualising visualizing visualisation visualization visualisations visualizations
categorise categorize categorised categorized categorises categorizes categorising categorizing categorisation categorization categorisations categorizations
prioritise prioritize prioritised prioritized prioritises prioritizes prioritising prioritizing prioritisation prioritization prioritisations prioritizations
summarise summarize summarised summarized summarises summarizes summarising summarizing summarisation summarization
finalise finalize finalised finalized finalises finalizes finalising finalizing finalisation finalization
initialise initialize initialised initialized initialises initializes initialising initializing initialisation initialization
optimise optimize optimised optimized optimises optimizes optimising optimizing optimisation optimization optimisations optimizations
standardise standardize standardised standardized standardises standardizes standardising standardizing standardisation standardization
specialise specialize specialised specialized specialises specializes specialising specializing specialisation specialization
customise customize customised customized customises customizes customising customizing customisation customization
centralise centralize centralised centralized centralises centralizes centralising centralizing centralisation centralization
characterise characterize characterised characterized characterises characterizes characterising characterizing characterisation characterization
generalise generalize generalised generalized generalises generalizes generalising generalizing generalisation generalization
formalise formalize formalised formalized formalising formalizing formalisation formalization
itemise itemize itemised itemized itemising itemizing itemisation itemization
modernise modernize modernised modernized modernising modernizing modernisation modernization
neutralise neutralize neutralised neutralized neutralises neutralizes neutralising neutralizing neutralisation neutralization
rationalise rationalize rationalised rationalized rationalising rationalizing rationalisation rationalization
realise realize realised realized realises realizes realising realizing realisation realization realisations realizations
serialise serialize serialised serialized serialises serializes serialising serializing serialisation serialization
stabilise stabilize stabilised stabilized stabilises stabilizes stabilising stabilizing stabilisation stabilization
subsidise subsidize subsidised subsidized subsidising subsidizing subsidisation subsidization
symbolise symbolize symbolised symbolized symbolising symbolizing symbolisation symbolization
synthesise synthesize synthesised synthesized synthesising synthesizing synthesisation synthesization
urbanise urbanize urbanised urbanized urbanising urbanizing urbanisation urbanization
verbalise verbalize verbalised verbalized verbalising verbalizing verbalisation verbalization
victimise victimize victimised victimized victimising victimizing victimisation victimization
apologise apologize apologised apologized apologising apologizing apologisation apologization
minimise minimize minimised minimized minimises minimizes minimising minimizing minimisation minimization
maximise maximize maximised maximized maximises maximizes maximising maximizing maximisation maximization
emphasise emphasize emphasised emphasized emphasises emphasizes emphasising emphasizing
recognise recognize recognised recognized recognises recognizes recognising recognizing
sanitise sanitize sanitised sanitized sanitises sanitizes sanitising sanitizing sanitisation sanitization
authorise authorize authorised authorized authorises authorizes authorising authorizing authorisation authorization authorisations authorizations
organise organize organised organized organises organizes organising organizing organisation organization organisations organizations organisational organizational
"""
# Each line is "uk1 us1 uk2 us2 ..." pairs.
for _line in _ISE.strip().splitlines():
    _toks = _line.split()
    for _i in range(0, len(_toks) - 1, 2):
        MAPPING[_toks[_i]] = _toks[_i + 1]

_WORDS = sorted(MAPPING, key=len, reverse=True)
_RE = re.compile(
    r"(?<!\w)(" + "|".join(re.escape(w) for w in _WORDS) + r")(?!\w)",
    re.IGNORECASE,
)


def _case_of(match_text: str, replacement: str) -> str:
    if match_text.isupper():
        return replacement.upper()
    if match_text[:1].isupper():
        return replacement.capitalize()
    return replacement


def sweep_text(text: str) -> tuple[str, int]:
    count = 0

    def _sub(m):
        nonlocal count
        count += 1
        return _case_of(m.group(1), MAPPING[m.group(1).lower()])

    return _RE.sub(_sub, text), count


def protect(text: str) -> str:
    for i, token in enumerate(PROTECTED):
        text = text.replace(token, f"{_SENTINEL}{i}__")
    return text


def unprotect(text: str) -> str:
    for i, token in enumerate(PROTECTED):
        text = text.replace(f"{_SENTINEL}{i}__", token)
    return text


_PY_TOKEN_TYPES = {tokenize.STRING, tokenize.COMMENT}
for _name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
    _t = getattr(tokenize, _name, None)
    if _t is not None:
        _PY_TOKEN_TYPES.add(_t)


def sweep_python_source(src: str):
    """Sweep only STRING/COMMENT token contents; identifiers untouched."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return src, -1

    lines = src.splitlines(keepends=True)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    edits = []
    total = 0
    for tok in tokens:
        if tok.type not in _PY_TOKEN_TYPES:
            continue
        srow, scol = tok.start
        erow, ecol = tok.end
        start = offsets[srow - 1] + scol
        end = offsets[erow - 1] + ecol
        seg = src[start:end]
        new_seg, n = sweep_text(seg)
        if n:
            edits.append((start, end, new_seg))
            total += n

    for start, end, new_seg in sorted(edits, reverse=True):
        src = src[:start] + new_seg + src[end:]
    return src, total


def iter_files():
    out = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.name in SKIP_FILES or p.suffix.lower() in BINARY_EXTS:
                continue
            out.append(p)
    return sorted(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if not args.apply and not args.dry_run:
        args.dry_run = True

    changed_files = 0
    total_repl = 0
    skipped_binary = 0
    unparsed = []

    for path in iter_files():
        try:
            raw = path.read_bytes()
            text = raw.decode("utf-8")
        except (UnicodeDecodeError, OSError):
            skipped_binary += 1
            continue

        is_py = path.suffix.lower() == ".py"
        work = protect(text)
        if is_py:
            new_work, n = sweep_python_source(work)
            if n == -1:
                unparsed.append(str(path.relative_to(REPO_ROOT)))
                continue
        else:
            new_work, n = sweep_text(work)
        new_text = unprotect(new_work)
        if new_text != text:
            changed_files += 1
            total_repl += max(n, 0)
            rel = path.relative_to(REPO_ROOT)
            if args.apply:
                path.write_text(new_text, encoding="utf-8", newline="")
            else:
                print(f"{rel}  ({n} hits)")

    mode = "APPLIED" if args.apply else "DRY-RUN"
    print(f"\n[{mode}] files changed: {changed_files}, "
          f"approx replacements: {total_repl}, "
          f"binary skipped: {skipped_binary}, "
          f"unparsed .py skipped: {len(unparsed)}")
    for u in unparsed:
        print(f"  UNPARSED: {u}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
