#!/usr/bin/env python3

# streaming summarizer for very large sandsifter logs
#
# summarize.py keeps every anomaly line and builds a catalog node and a set of
# attribute values per condensed instruction.  on multi-hour scans that is tens
# of millions of objects and needs far more memory than most machines have.
# this tool streams the log and keeps one compact record per condensed
# instruction, then prints a static report instead of the interactive catalog.
#
# usage: ./summarize_stream.py data/sync [--top 50] [--tsv groups.tsv]

import argparse
import platform
import sys
from binascii import hexlify
from heapq import nlargest

from summarize import prefixes_32, prefixes_64, signals, strip_prefixes, get_prefixes
from summarize import summarize as compact


def hexstr(b):
    return hexlify(b).decode('ascii')


def values(mask):
    v = []
    i = 0
    while mask:
        if mask & 1:
            v.append(i)
        mask >>= 1
        i += 1
    return v


def mask_summary(mask, f="%02x"):
    return compact(values(mask), f)


def prefix_summary(mask):
    p = values(mask >> 1)
    if mask & 1:
        s = compact(p)
        return "(__," + s + ")" if s else "(__)"
    return "(" + compact(p) + ")"


def signal_summary(mask):
    return "(" + ",".join(signals.get(s, str(s)) for s in values(mask)) + ")"


def set_arch(meta, prefixes, architecture):
    meta["architecture"] = architecture
    prefixes.clear()
    prefixes.update(prefixes_32)
    if architecture == 64:
        prefixes.update(prefixes_64)


def parse_header(line, meta, prefixes, force_arch):
    text = line[1:].strip()
    key, sep, value = text.partition(':')
    if not sep:
        return
    key = key.strip()
    value = value.strip()
    if key == "arch":
        if not force_arch:
            set_arch(meta, prefixes, 64 if "64" in value else 32)
    elif key == "processor":
        meta["processor"] = value
    elif key == "vendor_id":
        meta["vendor_id"] = value
    elif key == "cpu family":
        meta["cpu_family"] = value
    elif key == "model":
        meta["model"] = value
    elif key == "model name":
        meta["model_name"] = value
    elif key == "stepping":
        meta["stepping"] = value
    elif key == "microcode":
        meta["microcode"] = value


def main():
    parser = argparse.ArgumentParser(
        description="bounded-memory static report for large sifter logs")
    parser.add_argument("log", help="sifter log (data/sync or data/log)")
    parser.add_argument("--top", type=int, default=50,
        help="number of instruction groups to list (default: 50)")
    parser.add_argument("--tsv", metavar="FILE",
        help="also write every condensed group as tab-separated columns")
    parser.add_argument("--arch", choices=("32", "64"),
        help="instruction width; auto-detected from the '# arch:' header, "
             "else from the host (data/sync has no arch header)")
    parser.add_argument("--quiet", action="store_true",
        help="no progress on stderr")
    args = parser.parse_args()

    meta = {
        "architecture": 0,
        "processor": "n/a",
        "vendor_id": "n/a",
        "cpu_family": "n/a",
        "model": "n/a",
        "model_name": "n/a",
        "stepping": "n/a",
        "microcode": "n/a",
    }
    prefixes = set(prefixes_32)
    if args.arch:
        set_arch(meta, prefixes, int(args.arch))
    else:
        set_arch(meta, prefixes,
                64 if platform.machine() in ("x86_64", "amd64") else 32)
    seen_arch_header = False

    groups = {}  # condensed instruction -> [count, valid mask, signum mask, sicode mask, prefix mask]
    anomalies = 0
    skipped = 0

    with open(args.log, "r", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                if line[1:].strip().startswith("arch:"):
                    seen_arch_header = True
                parse_header(line, meta, prefixes, bool(args.arch))
                continue
            v = line.split()
            if len(v) < 5:
                skipped += 1
                continue
            try:
                raw = bytes.fromhex(v[0])
                valid = int(v[1])
                signum = int(v[3])
                sicode = int(v[4])
            except ValueError:
                skipped += 1
                continue

            base = strip_prefixes(raw, prefixes)
            p = get_prefixes(raw, prefixes)
            if len(base) == len(raw):
                p.add(0)
            pmask = 0
            for b in p:
                pmask |= 1 if b == 0 else 1 << (b + 1)

            vmask = 1 << valid if 0 <= valid < 64 else 0
            smask = 1 << signum if 0 <= signum < 64 else 1 << 63
            cmask = 1 << sicode if 0 <= sicode < 4096 else 1 << 4096

            e = groups.get(base)
            if e is None:
                groups[base] = [1, vmask, smask, cmask, pmask]
            else:
                e[0] += 1
                e[1] |= vmask
                e[2] |= smask
                e[3] |= cmask
                e[4] |= pmask

            anomalies += 1
            if not args.quiet and anomalies % 1000000 == 0:
                sys.stderr.write("  parsed %d lines, %d groups\n" %
                        (anomalies, len(groups)))
                sys.stderr.flush()

    if not seen_arch_header and not args.arch:
        sys.stderr.write("note: no '# arch:' header in %s; assuming %d-bit "
                "from the host, pass --arch to override\n" %
                (args.log, meta["architecture"]))

    width = 78
    print("=" * width)
    print(" PROCESSOR ANALYSIS SUMMARY (streaming)")
    print("=" * width)
    print()
    print(" %s" % meta["model_name"])
    print()
    print(" arch:       %d" % meta["architecture"])
    print(" processor:  %s" % meta["processor"])
    print(" vendor_id:  %s" % meta["vendor_id"])
    print(" cpu_family: %s" % meta["cpu_family"])
    print(" model:      %s" % meta["model"])
    print(" stepping:   %s" % meta["stepping"])
    print(" microcode:  %s" % meta["microcode"])
    print()
    print(" anomalies:  %d" % anomalies)
    print(" groups:     %d (distinct instructions after prefix condensation)" % len(groups))
    if skipped:
        print(" skipped:    %d unparsable lines" % skipped)

    if not groups:
        return

    # aggregate by first byte
    by_byte = {}
    by_len = {}
    for base, e in groups.items():
        b = base[0] if base else -1
        length_mask = 1 << min(len(base), 15)
        t = by_byte.get(b)
        if t is None:
            by_byte[b] = [e[0], 1, e[1], e[2], e[3], e[4], length_mask]
        else:
            t[0] += e[0]
            t[1] += 1
            t[2] |= e[1]
            t[3] |= e[2]
            t[4] |= e[3]
            t[5] |= e[4]
            t[6] |= length_mask
        l = by_len.get(len(base))
        if l is None:
            by_len[len(base)] = [e[0], 1]
        else:
            l[0] += e[0]
            l[1] += 1

    print()
    print("by instruction length:")
    print(" %7s %12s %12s" % ("length", "anomalies", "groups"))
    for l in sorted(by_len):
        print(" %7d %12d %12d" % (l, by_len[l][0], by_len[l][1]))

    print()
    print("by first byte:")
    print(" %-7s %11s %9s %-8s %-8s %-10s %-12s" %
            ("opcode", "anomalies", "groups", "valid", "length", "signum", "sicode"))
    for b in sorted(by_byte):
        t = by_byte[b]
        op = "(none)" if b < 0 else "%02x" % b
        print(" %-7s %11d %9d %-8s %-8s %-10s %-12s" %
                (op, t[0], t[1],
                 mask_summary(t[2], "%d"),
                 mask_summary(t[6], "%d"),
                 mask_summary(t[3], "%d"),
                 mask_summary(t[4], "%d")))

    print()
    print("top %d instruction groups by anomaly count:" % args.top)
    print(" %-30s %10s  %s" % ("instruction", "anomalies", "attributes"))
    for base, e in nlargest(args.top, groups.items(), key=lambda kv: kv[1][0]):
        print(" %-30s %10d  v:(%s) l:(%d) s:(%s) c:(%s) p:%s" %
                (hexstr(base) if base else "(empty)", e[0],
                 mask_summary(e[1], "%d"), len(base),
                 mask_summary(e[2], "%d"), mask_summary(e[3], "%d"),
                 prefix_summary(e[4])))

    if args.tsv:
        with open(args.tsv, "w") as f:
            f.write("instruction\tcount\tvalid\tsignum\tsicode\tprefixes\n")
            for base, e in groups.items():
                f.write("%s\t%d\t%x\t%x\t%x\t%x\n" %
                        (hexstr(base), e[0], e[1], e[2], e[3], e[4]))
        sys.stderr.write("wrote %d groups to %s\n" % (len(groups), args.tsv))


if __name__ == "__main__":
    main()
