#!/usr/bin/env python3
"""Fetch the SDIO LAN/WLAN packs listed in netdrivers.json into <dir>, verified.

Order per pack: already in <dir> with the right hash -> keep; SDIO webseed over HTTPS; else the
official SDIO_Update.torrent (aria2c, only the missing files). A pack is accepted when its sha256
matches the pin, or (pin null) when every torrent piece hash of it matches the pinned torrent.
Prints each pack's sha256. Linux CI only (needs curl and aria2c).
usage: netdrv-fetch.py <netdrivers.json> <dir>
"""
import hashlib, json, os, subprocess, sys, urllib.request


def bdec(s, i=0):
    c = s[i:i + 1]
    if c == b"i":
        j = s.index(b"e", i); return int(s[i + 1:j]), j + 1
    if c == b"l":
        i += 1; out = []
        while s[i:i + 1] != b"e":
            v, i = bdec(s, i); out.append(v)
        return out, i + 1
    if c == b"d":
        i += 1; out = {}
        while s[i:i + 1] != b"e":
            k, i = bdec(s, i); v, i = bdec(s, i); out[k] = v
        return out, i + 1
    j = s.index(b":", i); n = int(s[i:j]); return s[j + 1:j + 1 + n], j + 1 + n


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main(cfgp, d):
    cfg = json.load(open(cfgp))
    os.makedirs(d, exist_ok=True)
    tp = os.path.join(d, "SDIO_Update.torrent")
    if not os.path.exists(tp) or sha256(tp) != cfg["torrent_sha256"]:
        urllib.request.urlretrieve(cfg["torrent"], tp)
    traw = open(tp, "rb").read()
    i = traw.index(b"4:info") + 6; _, j = bdec(traw, i)
    ih = hashlib.sha1(traw[i:j]).hexdigest()
    if ih != cfg["torrent_infohash_v1"]:
        sys.exit(f"torrent info-hash {ih} != pinned {cfg['torrent_infohash_v1']} (SDIO published a new release: update netdrivers.json)")
    info = bdec(traw)[0][b"info"]; plen = info[b"piece length"]; P = info[b"pieces"]
    table, off, order = {}, 0, []
    for f in info[b"files"]:
        p = "/".join(x.decode() for x in f[b"path"]); table[p] = (off, f[b"length"]); order.append(p); off += f[b"length"]
    total = off

    def piece_ok(path, local):
        o, L = table[path]
        if o % plen or os.path.getsize(local) != L:
            return False
        k = o // plen
        with open(local, "rb") as fh:
            while True:
                b = fh.read(plen)
                if not b:
                    return True
                if len(b) < plen and o + L < total:
                    b += b"\0" * (plen - len(b))
                if hashlib.sha1(b).digest() != P[k * 20:k * 20 + 20]:
                    return False
                k += 1

    def ok(pk, local):
        if not os.path.exists(local):
            return False
        return sha256(local) == pk["sha256"] if pk["sha256"] else piece_ok(pk["path"], local)

    todo = []
    for pk in cfg["packs"]:
        local = os.path.join(d, os.path.basename(pk["path"]))
        if ok(pk, local):
            print("cached ", pk["path"]); continue
        url = cfg["webseed"] + pk["path"]
        r = subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", local, url])
        if r.returncode == 0 and ok(pk, local):
            print("webseed", pk["path"]); continue
        if os.path.exists(local):
            os.remove(local)
        todo.append(pk)
    if todo:
        # torrent: select only the missing packs (aria2c numbers files from 1, pad files included)
        idx = [str(order.index(pk["path"]) + 1) for pk in todo]
        tdir = os.path.join(d, "torrent")
        cmd = ["aria2c", "--seed-time=0", "--bt-stop-timeout=900", "--summary-interval=60", "--file-allocation=none",
               "--check-integrity=true", f"--select-file={','.join(idx)}", "-d", tdir, tp]
        print("torrent", [pk["path"] for pk in todo], flush=True)
        subprocess.run(cmd, timeout=3600)
        for pk in todo:
            got = os.path.join(tdir, info[b"name"].decode(), pk["path"])
            local = os.path.join(d, os.path.basename(pk["path"]))
            if os.path.exists(got):
                os.replace(got, local)
            if not ok(pk, local):
                sys.exit(f"{pk['path']}: not fetched or failed verification")
            print("torrent", pk["path"])
    for pk in cfg["packs"]:
        local = os.path.join(d, os.path.basename(pk["path"]))
        h = sha256(local)
        flag = "pinned" if pk["sha256"] == h else "UNPINNED (torrent-verified)"
        print(f"sha256 {h}  {os.path.basename(local)}  {os.path.getsize(local)}  {flag}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
