#!/usr/bin/env python3
"""SBOM for ENFORIX binaries: CycloneDX 1.5 JSON + Markdown table.
Usage: scripts/sbom.py <out-dir> <binary>...   (reads `go version -m`, licences from the module cache)"""
import json, os, re, subprocess, sys, uuid, datetime
out, bins = sys.argv[1], sys.argv[2:]
cache = subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip()
def esc(p): return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), p)
def licence(path, ver):
    d = os.path.join(cache, esc(path) + "@" + ver)
    for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE"):
        f = os.path.join(d, n)
        if os.path.exists(f):
            t = open(f, errors="ignore").read(3000)
            for k, v in [("Apache License", "Apache-2.0"), ("Mozilla Public License", "MPL-2.0"), ("MIT License", "MIT"),
                         ("Permission is hereby granted, free of charge", "MIT"), ("Redistribution and use in source and binary forms", "BSD-3-Clause"),
                         ("ISC License", "ISC")]:
                if k in t:
                    if v == "BSD-3-Clause" and "Neither the name" not in t:
                        v = "BSD-2-Clause"
                    return v
            return "see " + n
    return "unknown"
comps, used = {}, {}
for b in bins:
    info = subprocess.check_output(["go", "version", "-m", b], text=True)
    for line in info.splitlines():
        f = line.split("\t")
        if len(f) >= 4 and f[1] == "dep":
            key = (f[2], f[3]); comps.setdefault(key, set()).add(os.path.basename(b))
    gov = info.splitlines()[0].split(": ")[1]
rows = sorted(comps)
bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
       "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                    "component": {"type": "application", "name": "ENFORIX", "version": "0.1.0", "supplier": {"name": "Ametecs India Private Limited"}},
                    "tools": [{"name": "scripts/sbom.py"}]},
       "components": [{"type": "library", "name": "golang/go stdlib", "version": gov, "purl": "pkg:golang/stdlib@" + gov, "licenses": [{"license": {"id": "BSD-3-Clause"}}]}]}
md = ["| Module | Version | Licence | Used in |", "|---|---|---|---|", f"| Go standard library | {gov} | BSD-3-Clause | all |"]
for p, v in rows:
    l = licence(p, v)
    c = {"type": "library", "name": p, "version": v, "purl": f"pkg:golang/{p}@{v}"}
    c["licenses"] = [{"license": {"id": l}}] if not l.startswith(("see", "unknown")) else [{"license": {"name": l}}]
    bom["components"].append(c)
    md.append(f"| {p} | {v} | {l} | {', '.join(sorted(comps[(p, v)]))} |")
json.dump(bom, open(os.path.join(out, "sbom.cdx.json"), "w"), indent=1)
open(os.path.join(out, "SBOM-table.md"), "w").write("\n".join(md) + "\n")
print(len(rows), "modules")
