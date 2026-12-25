"""Bring the Rust part of THIRD_PARTY_NOTICES.md up to date and collect the licence texts.

    python scripts/third_party_notices.py          write both files
    python scripts/third_party_notices.py --check  fail when they are out of date

Reads `cargo metadata --locked --offline` and the licence files that every
crate carries in the local cargo registry (run `cargo fetch --locked` first).
Writes tables and counts in THIRD_PARTY_NOTICES.md and all texts to
packaging/notices/rust-crates.txt, which the packagers copy to `licenses/`.
"""
import collections
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
NOTICES = ROOT / "THIRD_PARTY_NOTICES.md"
TEXTS = ROOT / "packaging/notices/rust-crates.txt"
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.I)


def packages():
    out = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
        cwd=ROOT, check=True, capture_output=True,
    ).stdout
    listed = json.loads(out)["packages"]
    order = lambda p: (p["name"], p["version"])
    own = sorted((p for p in listed if not p["source"]), key=order)
    other = sorted((p for p in listed if p["source"]), key=order)
    unlicensed = [p["name"] for p in other if not p["license"]]
    if unlicensed:
        sys.exit(f"no licence declared: {', '.join(unlicensed)}")
    return own, other


def rows(listed):
    return "".join(f"| `{p['name']}` | {p['version']} | {p['license']} |\n" for p in listed)


def notices(text, own, other):
    kinds = collections.Counter(p["license"] for p in other)
    summary = "".join(
        f"| `{kind}` | {count} |\n"
        for kind, count in sorted(kinds.items(), key=lambda item: (-item[1], item[0]))
    )
    legacy = kinds["MIT/Apache-2.0"]
    version = own[0]["version"]
    for pattern, new in [
        (r"(\| Rust crates \(third party\) \| )\d+( packages)", rf"\g<1>{len(other)}\2"),
        (r"(\| QAT workspace Rust crates \| )\d+ packages, version [\d.]+", rf"\g<1>{len(own)} packages, version {version}"),
        (r"(\| Declared licence expression \| Packages \|\n\| --- \| ---: \|\n)(?:\| `.*\n)+\| \*\*Total\*\* \| \*\*\d+\*\* \|\n",
         lambda m: m[1] + summary + f"| **Total** | **{len(other)}** |\n"),
        (r"(\*\*Unicode-3\.0\*\* \()\d+", rf"\g<1>{kinds['Unicode-3.0']}"),
        (r"(`MIT/Apache-2\.0` \()\d+", rf"\g<1>{legacy}"),
        (r"(## Appendix A — third-party Rust crates \()\d+", rf"\g<1>{len(other)}"),
        (r"(\| Crate \| Version \| Declared licence expression \|\n\| --- \| --- \| --- \|\n)(?:\| `.*\n)+", lambda m: m[1] + rows(other)),
        (r"(## Appendix B — QAT workspace crates \()\d+", rf"\g<1>{len(own)}"),
        (r"(\| Workspace package \| Version \| Declared licence \|\n\| --- \| --- \| --- \|\n)(?:\| `.*\n)+", lambda m: m[1] + rows(own)),
    ]:
        text, found = re.subn(pattern, new, text)
        if found != 1:
            sys.exit(f"THIRD_PARTY_NOTICES.md: expected one place for {pattern[:60]!r}, found {found}")
    return text


def texts(other):
    crates_of = collections.OrderedDict()
    without = []
    for package in other:
        folder = pathlib.Path(package["manifest_path"]).parent
        found = [f for f in sorted(folder.iterdir()) if f.is_file() and LICENCE_FILE.match(f.name)]
        nested = folder / "LICENSES"
        if nested.is_dir():
            found += sorted(f for f in nested.iterdir() if f.is_file())
        if not found:
            without.append(package)
        for file in found:
            body = file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
            body = "\n".join(line.rstrip() for line in body.strip().split("\n"))
            name = f"{package['name']} {package['version']}"
            names = crates_of.setdefault(body, [])
            if name not in names:
                names.append(name)
    line = "=" * 78
    parts = [
        "Licence texts of the Rust crates that QAT is built from.\n"
        "Made by scripts/third_party_notices.py. Declared licences: THIRD_PARTY_NOTICES.md.\n"
    ]
    if without:
        parts.append(
            f"{line}\nThese crates carry no licence file of their own; their declaration is:\n\n"
            + "".join(
                f"{p['name']} {p['version']}: {p['license']} ({p['repository'] or 'no address given'})\n"
                for p in without
            )
        )
    for body, names in crates_of.items():
        parts.append(f"{line}\n{', '.join(names)}\n{line}\n\n{body}\n")
    return "\n".join(parts), without


def main():
    own, other = packages()
    old = NOTICES.read_text(encoding="utf-8")
    wanted = [(NOTICES, notices(old, own, other))]
    bundle, without = texts(other)
    wanted.append((TEXTS, bundle))
    if "--check" in sys.argv:
        stale = [p.name for p, text in wanted if not p.exists() or p.read_text(encoding="utf-8") != text]
        if stale:
            sys.exit(f"out of date: {', '.join(stale)}; run python scripts/third_party_notices.py")
    else:
        for path, text in wanted:
            path.write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(other)} crates, {len(own)} of our own, {len(bundle)} characters of licence texts")
    print("without a licence file:", ", ".join(p["name"] for p in without) or "none")


main()
