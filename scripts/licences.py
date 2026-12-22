#!/usr/bin/env python3
"""Writes crates/agent/assets/third-party.txt: the licences of everything in
the programs we give out, which `overlobby licences` prints.

    scripts/licences.py           write it, after a dependency changed
    scripts/licences.py --check   fail if it is out of date
"""
import json, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crates/agent/assets/third-party.txt"
TARGETS = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl", "x86_64-pc-windows-msvc"]
OURS = {"overlobby-agent", "overlobby-app"}
NAMES = ("license", "licence", "copying", "copyright", "notice", "unlicense")


def run(*cmd):
    return json.loads(subprocess.run(cmd, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout)


def texts(folder):
    files = (f for f in sorted(pathlib.Path(folder).iterdir()) if f.is_file() and f.name.lower().startswith(NAMES))
    return ["\n".join(l.rstrip() for l in f.read_text("utf-8", "replace").strip().splitlines()) for f in files]


def crates():
    """Every crate that is compiled into the programs, not what only builds them."""
    found = {}
    for target in TARGETS:
        meta = run("cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", target)
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        todo = [i for i, p in packages.items() if p["name"] in OURS]
        seen = set()
        while todo:
            i = todo.pop()
            if i in seen:
                continue
            seen.add(i)
            todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
            p = packages[i]
            if i not in meta["workspace_members"]:
                found[f"{p['name']} {p['version']}"] = (p["license"], ", ".join(p["authors"]), texts(pathlib.Path(p["manifest_path"]).parent))
    return found


def npm():
    found = {}
    for licence, packages in run("pnpm", "--filter", "@overlobby/client", "licenses", "list", "--prod", "--json").items():
        for p in packages:
            if not p["name"].startswith("@types/") and p["name"] != "csstype":
                for version, path in zip(p["versions"], p["paths"]):
                    found[f"{p['name']} {version} (npm)"] = (licence, p.get("author") or "", texts(path))
    return found


def main():
    parts = {**crates(), **npm()}
    for f in sorted((ROOT / "scripts/licences").iterdir()):
        parts[f.stem] = ("", "", [f.read_text().strip()])
    by_text, bare = {}, []
    for name, (licence, authors, found) in sorted(parts.items()):
        for t in found:
            by_text.setdefault(t, []).append(name)
        if not found:
            bare.append(f"{name}: {licence}" + (f". By {authors}" if authors else ""))
    out = ["Overlobby contains software by others, under these licences.\n"]
    if bare:
        out.append("These came without a licence text of their own; the texts are among those below.\n\n" + "\n".join(bare) + "\n")
    for text, names in sorted(by_text.items(), key=lambda x: x[1]):
        out.append("=" * 78 + "\n" + "\n".join(names) + "\n" + "-" * 78 + "\n\n" + text + "\n")
    new = "\n".join(out)
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != new:
            sys.exit("third-party.txt is out of date: run scripts/licences.py")
        return
    OUT.write_text(new)
    print(f"{OUT.relative_to(ROOT)}: {len(parts)} packages, {len(new) >> 10} KiB")
    for b in bare:
        print("  without a text:", b)


main()
