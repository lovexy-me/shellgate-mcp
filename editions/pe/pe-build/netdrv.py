#!/usr/bin/env python3
"""AI-PE universal NIC drivers: SDIO LAN + WLAN driver packs -> one small per-arch pack for the PE.

Nothing here ships driver binaries: the packs are fetched from SDIO's official distribution at build
time (netdrivers.json pins the torrent info-hash and every pack's sha256) and this script turns the
unpacked packs into

    <out>/<arch>/drv/<id>/...      one folder per selected INF: the INF, its catalog, and only the files
                                   the INF itself names (SourceDisksFiles); no setup.exe / msi / docs
    <out>/<arch>/index.tsv         hwid <TAB> id <TAB> inf name <TAB> DriverVer date <TAB> version <TAB> class <TAB> min OS
    <out>/<arch>/stats.json        counts and sizes, for the build report

Selection: for every target OS of an arch (amd64: Windows 7 and 10/11; x86: XP, 7 and 10) the INF a
plain "newest DriverVer wins" ranking would pick for each hardware ID is kept; INFs that never win are
dropped (SDIO keeps many old versions of the same driver side by side). Identical INFs are kept once.

usage: netdrv.py <unpacked packs dir> <out dir>
"""
import hashlib, json, os, re, shutil, sys
from collections import defaultdict

ARCHES = {"amd64": [(6, 1), (10, 0)], "x86": [(5, 1), (6, 1), (10, 0)]}
INSTALLER_EXT = {".exe", ".msi", ".msu", ".cab", ".zip", ".7z", ".rar", ".chm", ".pdf", ".htm", ".html", ".txt", ".rtf", ".doc", ".docx", ".url", ".lnk", ".bat", ".cmd", ".vbs", ".ps1", ".ico", ".bmp", ".png", ".jpg"}
NET_CLASSES = {"net", "netservice", "nettrans", "netclient"}


def read_inf(path):
    b = open(path, "rb").read()
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8", "replace")
    if len(b) > 4 and b[1:2] == b"\0" and b[3:4] == b"\0":
        return b.decode("utf-16-le", "replace")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def parse(text):
    """INF -> {section_lower: [lines]} with comments stripped and continuation lines joined."""
    secs, cur, pend = defaultdict(list), None, ""
    for raw in text.splitlines():
        line, q = "", False
        for ch in raw:
            if ch == '"':
                q = not q
            if ch == ";" and not q:
                break
            line += ch
        line = line.strip()
        if pend:
            line, pend = pend + line, ""
        if line.endswith("\\"):
            pend = line[:-1]
            continue
        if not line:
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            cur = m.group(1).strip().lower()
            secs[cur]
            continue
        if cur is not None:
            secs[cur].append(line)
    return secs


def kv(line):
    if "=" not in line:
        return None, [x.strip() for x in line.split(",")]
    k, v = line.split("=", 1)
    return k.strip(), [x.strip() for x in v.split(",")]


def strings(secs):
    out = {}
    for s in secs:
        if s == "strings" or s.startswith("strings."):
            for l in secs[s]:
                k, v = kv(l)
                if k and v:
                    out.setdefault(k.lower(), ",".join(v).strip('"'))
    return out


def subst(v, st):
    return re.sub(r"%([^%]+)%", lambda m: st.get(m.group(1).lower(), m.group(0)), v)


def decoration_arch_ver(dec):
    """'NTamd64.10.0...16299' -> ('amd64', (10, 0)); '' -> ('x86', (0, 0)); NTia64/NTarm* -> (None, ..)"""
    d = dec.lower()
    if d == "":
        return "x86", (0, 0)
    m = re.match(r"^nt(amd64|x86|ia64|arm64|arm)?(?:\.(\d+)(?:\.(\d+))?)?", d)
    if not m:
        return None, (0, 0)
    a = m.group(1)
    if a in ("ia64", "arm", "arm64"):
        return None, (0, 0)
    ver = (int(m.group(2) or 0), int(m.group(3) or 0))
    if a is None:   # "NT" / "NT.6.1": any NT platform, both arches
        return "any", ver
    return a, ver


def driver_ver(secs, st):
    for l in secs.get("version", []):
        k, v = kv(l)
        if k and k.lower() == "driverver" and v:
            date = subst(v[0], st)
            m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", date)
            dkey = (int(m.group(3)), int(m.group(1)), int(m.group(2))) if m else (0, 0, 0)
            ver = subst(v[1], st) if len(v) > 1 else ""
            vkey = tuple(int(x) for x in re.findall(r"\d+", ver)[:4])
            return dkey, vkey, date, ver
    return (0, 0, 0), (), "", ""


def version_value(secs, key):
    for l in secs.get("version", []):
        k, v = kv(l)
        if k and k.lower() == key and v:
            return v[0].strip('"')
    return ""


def analyse(inf_path):
    secs = parse(read_inf(inf_path))
    st = strings(secs)
    cls = subst(version_value(secs, "class"), st).lower()
    dkey, vkey, date, ver = driver_ver(secs, st)
    models = {}   # arch -> list of (minver, [hwids])
    for l in secs.get("manufacturer", []):
        k, v = kv(l)
        if not v or not v[0]:
            continue
        base, decs = v[0], v[1:] if len(v) > 1 else []
        # the undecorated section is the x86 list (and the only one before XP); decorated ones per platform
        cands = [("", base.lower())] + [(d, f"{base}.{d}".lower()) for d in decs if d]
        for dec, sec in cands:
            if sec not in secs:
                continue
            arch, mv = decoration_arch_ver(dec)
            if arch is None:
                continue
            ids = []
            for ml in secs[sec]:
                _, mv2 = kv(ml)
                if len(mv2) >= 2:
                    ids += [subst(x, st).strip().strip('"').upper() for x in mv2[1:] if x.strip()]
            for a in (["amd64", "x86"] if arch == "any" else [arch]):
                models.setdefault(a, []).append((mv, ids))
    return secs, st, cls, dkey, vkey, date, ver, models


def files_for(secs, st, arch, inf_dir):
    """Files (relative to the INF's folder) the INF names for this arch, plus its catalog."""
    plat = {"amd64": "amd64", "x86": "x86"}[arch]
    names = {}
    for s in ("sourcedisksnames", f"sourcedisksnames.{plat}"):
        for l in secs.get(s, []):
            k, v = kv(l)
            if k:
                path = subst(v[3], st).strip('"').strip("\\") if len(v) > 3 else ""
                names[k] = path
    files = set()
    listed = False
    for s in ("sourcedisksfiles", f"sourcedisksfiles.{plat}"):
        for l in secs.get(s, []):
            listed = True
            k, v = kv(l)
            if not k:
                k = v[0]; v = []
            k = subst(k, st).strip('"')
            disk = v[0] if v else "1"
            sub = subst(v[1], st).strip('"').strip("\\") if len(v) > 1 and v[1] else ""
            rel = os.path.join(names.get(disk, ""), sub, k).replace("\\", "/").strip("/")
            files.add(rel)
    for key in (f"catalogfile.nt{plat}", "catalogfile.nt", "catalogfile"):
        c = version_value(secs, key)
        if c:
            files.add(subst(c, st))
            break
    if not listed:   # INFs with no SourceDisksFiles (common for in-box style INFs): the folder's driver files
        for f in os.listdir(inf_dir):
            if os.path.splitext(f)[1].lower() in (".sys", ".cat", ".dll", ".bin", ".fw"):
                files.add(f)
    return files


def pe_machine(path):
    """PE header machine of a .sys/.dll: 'amd64', 'x86', other string, or None when not a PE file."""
    try:
        with open(path, "rb") as f:
            b = f.read(4096)
        if b[:2] != b"MZ":
            return None
        o = int.from_bytes(b[0x3C:0x40], "little")
        if b[o:o + 4] != b"PE\0\0":
            return None
        m = int.from_bytes(b[o + 4:o + 6], "little")
        return {0x8664: "amd64", 0x14C: "x86"}.get(m, hex(m))
    except OSError:
        return None


def resolve(inf_dir, rel):
    """Case-insensitive lookup of rel under inf_dir."""
    cur = inf_dir
    for part in rel.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            cur = os.path.dirname(cur); continue
        try:
            hit = next((e for e in os.listdir(cur) if e.lower() == part.lower()), None)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if hit is None:
            return None
        cur = os.path.join(cur, hit)
    return cur if os.path.isfile(cur) else None


def main(src, out):
    infs = []
    for root, _, fs in os.walk(src):
        for f in fs:
            if f.lower().endswith(".inf"):
                infs.append(os.path.join(root, f))
    infs.sort()
    print(f"{len(infs)} INFs under {src}", flush=True)
    parsed, bad = [], 0
    for p in infs:
        try:
            parsed.append((p,) + analyse(p))
        except Exception as e:   # noqa: BLE001
            bad += 1
            print("skip", os.path.relpath(p, src), e)
    shutil.rmtree(out, ignore_errors=True)
    report = {"infs_total": len(infs), "infs_unparsable": bad, "arches": {}}
    for arch, targets in ARCHES.items():
        # candidates: (inf, minver, ids)
        win = {}   # (target, hwid) -> (rankkey, idx)
        wrong_arch = 0
        for i, (p, secs, st, cls, dkey, vkey, date, ver, models) in enumerate(parsed):
            if cls and cls not in NET_CLASSES:
                continue
            if arch in models:
                # an INF can claim a platform its binaries are not built for ("NT" decorations, copied INFs):
                # trust the .sys files' PE headers when there are any
                sysm = [pe_machine(f) for f in (resolve(os.path.dirname(p), r) for r in files_for(secs, st, arch, os.path.dirname(p)) if r.lower().endswith(".sys")) if f]
                sysm = [m for m in sysm if m]
                if sysm and arch not in sysm:
                    wrong_arch += 1
                    continue
            for mv, ids in models.get(arch, []):
                for t in targets:
                    if mv > t:
                        continue
                    for h in ids:
                        key = (dkey, vkey, mv)
                        cur = win.get((t, h))
                        if cur is None or key > cur[0]:
                            win[(t, h)] = (key, i)
        keep = sorted({i for _, i in win.values()})
        adir = os.path.join(out, arch)
        os.makedirs(os.path.join(adir, "drv"), exist_ok=True)
        seen, index, missing, size, nfiles, dup = {}, [], 0, 0, 0, 0
        ext_count = defaultdict(int)
        for i in keep:
            p, secs, st, cls, dkey, vkey, date, ver, models = parsed[i]
            inf_dir = os.path.dirname(p)
            rels = sorted(files_for(secs, st, arch, inf_dir))
            found = []
            for r in rels:
                if os.path.splitext(r)[1].lower() in INSTALLER_EXT:
                    continue
                full = resolve(inf_dir, r)
                if full is None:
                    missing += 1
                    continue
                found.append((r, full))
            h = hashlib.sha256(open(p, "rb").read())
            for r, full in found:
                h.update(r.lower().encode()); h.update(open(full, "rb").read())
            did = h.hexdigest()[:12]
            if did in seen:
                dup += 1
            else:
                seen[did] = True
                d = os.path.join(adir, "drv", did)
                os.makedirs(d, exist_ok=True)
                shutil.copy2(p, os.path.join(d, os.path.basename(p)))
                for r, full in found:
                    dst = os.path.join(d, r)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(full, dst)
                    size += os.path.getsize(full); nfiles += 1
                    ext_count[os.path.splitext(r)[1].lower()] += 1
                size += os.path.getsize(p); nfiles += 1
            minv = min((mv for mv, _ in models.get(arch, [])), default=(0, 0))
            ids = sorted({x for mv, ids in models.get(arch, []) for x in ids})
            for x in ids:
                index.append(f"{x}\t{did}\t{os.path.basename(p)}\t{date}\t{ver}\t{cls}\t{minv[0]}.{minv[1]}")
        index = sorted(set(index))
        open(os.path.join(adir, "index.tsv"), "w", encoding="utf-8", newline="\n").write("\n".join(index) + "\n")
        st_ = {"infs_kept": len(seen), "infs_duplicate": dup, "infs_wrong_arch": wrong_arch, "files": nfiles, "bytes": size,
               "files_missing": missing, "hwids": len({l.split("\t")[0] for l in index}), "by_ext": dict(ext_count)}
        json.dump(st_, open(os.path.join(adir, "stats.json"), "w"), indent=1)
        report["arches"][arch] = st_
        print(arch, json.dumps(st_), flush=True)
    json.dump(report, open(os.path.join(out, "stats.json"), "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
