#!/usr/bin/env python3
"""ioc_to_sigma.py - convert threat-intel indicators into detection rules.

Reads a JSON file of indicators (the format produced by opencti_export.py,
or any hand-written file in the same shape) and emits:

  * one Sigma rule per indicator type (watchlist-match style)
  * one Splunk SPL search per indicator type (plain text, .spl files)

Lab framing, read this before trusting the output:
  * The generated Sigma uses a small field map (FIELD_MAP below). Real
    environments name these fields differently (dest_ip vs dst_ip vs
    DestinationIp, cs-host vs site.domain vs host, ...). Edit FIELD_MAP or
    post-process the YAML for your SIEM. The rules are a starting point,
    not drop-in detections.
  * Watchlist rules are only as good as the feed. Stale indicators cause
    false positives; the valid_until date from OpenCTI is copied into each
    rule so an analyst can see when an IOC went stale.
  * Only IPv4, IPv6, domain, URL and SHA-256/MD5 indicators are handled.
    Everything else is skipped with a warning on stderr.

Stdlib only. No third-party packages.

Usage:
    python3 ioc_to_sigma.py --input samples/indicators.json --outdir output/opencti-iocs
"""

import argparse
import datetime
import json
import re
import sys

# IOC type -> (sigma field, sigma logsource, spl field list, description)
# Field names are *starting points*. See the lab note above.
FIELD_MAP = {
    "ipv4": {
        "sigma_field": "dst_ip",
        "logsource": {"category": "network_connection"},
        "spl_fields": ["src_ip", "dest_ip", "dst", "dest"],
        "title": "OpenCTI IPv4 watchlist match",
        "filename": "opencti_ipv4_watchlist",
    },
    "ipv6": {
        "sigma_field": "dst_ip",
        "logsource": {"category": "network_connection"},
        "spl_fields": ["src_ip", "dest_ip", "dst", "dest"],
        "title": "OpenCTI IPv6 watchlist match",
        "filename": "opencti_ipv6_watchlist",
    },
    "domain": {
        "sigma_field": "query",
        "logsource": {"category": "dns"},
        "spl_fields": ["query", "dns_query", "domain", "cs_host"],
        "title": "OpenCTI domain watchlist match (DNS)",
        "filename": "opencti_domain_watchlist",
    },
    "url": {
        "sigma_field": "url",
        "logsource": {"category": "webserver"},
        "spl_fields": ["url", "uri", "cs_uri"],
        "title": "OpenCTI URL watchlist match (web)",
        "filename": "opencti_url_watchlist",
    },
    "sha256": {
        "sigma_field": "Hashes",
        "logsource": {"product": "windows", "category": "process_creation"},
        "spl_fields": ["Hashes", "file_hash", "sha256", "hash"],
        "title": "OpenCTI SHA-256 watchlist match",
        "filename": "opencti_sha256_watchlist",
    },
    "md5": {
        "sigma_field": "Hashes",
        "logsource": {"product": "windows", "category": "process_creation"},
        "spl_fields": ["Hashes", "file_hash", "md5", "hash"],
        "title": "OpenCTI MD5 watchlist match",
        "filename": "opencti_md5_watchlist",
    },
}

SUPPORTED_TYPES = tuple(FIELD_MAP.keys())


def yaml_quote(value):
    """Quote a string for safe inclusion in a YAML double-quoted scalar."""
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"' 


def normalise_indicator(raw):
    """Return {type, value, ...} or None if the indicator is unusable."""
    itype = str(raw.get("type", "")).strip().lower()
    value = str(raw.get("value", "")).strip()
    if not itype or not value:
        return None
    if itype not in SUPPORTED_TYPES:
        return None
    return {
        "type": itype,
        "value": value,
        "source": str(raw.get("source", "unknown")),
        "confidence": raw.get("confidence"),
        "valid_until": raw.get("valid_until"),
    }


def group_by_type(indicators):
    grouped = {t: [] for t in SUPPORTED_TYPES}
    skipped = 0
    for raw in indicators:
        ind = normalise_indicator(raw)
        if ind is None:
            skipped += 1
            continue
        grouped[ind["type"]].append(ind)
    return {k: v for k, v in grouped.items() if v}, skipped


def sigma_rule(itype, indicators, author, date_str):
    """Render one Sigma rule (YAML text) for a group of same-type indicators."""
    meta = FIELD_MAP[itype]
    field = meta["sigma_field"]
    values = sorted({i["value"] for i in indicators})
    sources = sorted({i["source"] for i in indicators})
    conf = [i["confidence"] for i in indicators if isinstance(i["confidence"], (int, float))]
    avg_conf = round(sum(conf) / len(conf)) if conf else None
    stale = sorted({str(i["valid_until"]) for i in indicators if i.get("valid_until")})

    logsource_lines = "\n".join(
        "  {}: {}".format(k, v) for k, v in meta["logsource"].items()
    )
    value_lines = "\n".join("    - {}".format(yaml_quote(v)) for v in values)

    lines = [
        "title: {}".format(meta["title"]),
        "id: generated-{}".format(meta["filename"].replace("_", "-")),
        "status: experimental",
        "description: >",
        "  Watchlist match against {n} {t} indicator(s) exported from OpenCTI".format(
            n=len(values), t=itype),
        "  (source feed(s): {s}). Generated by ioc_to_sigma.py - review field".format(
            s=", ".join(sources)),
        "  names against your log schema before enabling.",
        "author: {}".format(author),
        "date: {}".format(date_str),
        "references:",
        "  - https://github.com/ahmedsayed-sec/threat-intel-to-detections",
        "logsource:",
        logsource_lines,
        "detection:",
        "  selection:",
        "    {}:".format(field),
        value_lines,
        "  condition: selection",
        "falsepositives:",
        "  - Stale indicators (check valid_until), shared hosting, CDN domains",
        "  - Internal scanners or sandbox traffic if the feed ingests them",
        "level: {}".format("low" if avg_conf is not None and avg_conf < 50 else "medium"),
        "tags:",
        "  - attack.threat_intel",
    ]
    if avg_conf is not None:
        lines.append("# opencti_avg_confidence: {}".format(avg_conf))
    if stale:
        lines.append("# opencti_earliest_valid_until: {}".format(stale[0]))
    return "\n".join(lines) + "\n"


def spl_search(itype, indicators):
    """Render one Splunk SPL search for a group of same-type indicators."""
    meta = FIELD_MAP[itype]
    values = sorted({i["value"] for i in indicators})
    quoted = ", ".join(yaml_quote(v) for v in values)
    clauses = ["{f} IN ({q})".format(f=f, q=quoted) for f in meta["spl_fields"]]
    search = " OR ".join("({})".format(c) for c in clauses)
    header = (
        "| tstats summariesonly=false allow_old_summaries=true count FROM datamodel=Network_Traffic\n"
        "| rename All_traffic.* AS *\n" if itype in ("ipv4", "ipv6") else ""
    )
    return (
        "{header}search {search}\n"
        "| eval ioc_feed=\"opencti\", ioc_type=\"{t}\"\n"
        "| table _time, host, user, src_ip, dest_ip, query, url, Hashes, ioc_feed, count\n"
        "| sort -count\n"
    ).format(header=header, search=search, t=itype)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, help="indicators JSON file")
    parser.add_argument("--outdir", required=True, help="output directory")
    parser.add_argument("--author", default="ahmedsayed-sec")
    args = parser.parse_args(argv)

    with open(args.input, "r", encoding="utf-8") as fh:
        indicators = json.load(fh)
    if not isinstance(indicators, list):
        parser.error("input JSON must be a list of indicator objects")

    grouped, skipped = group_by_type(indicators)
    if skipped:
        print("warning: skipped {} unsupported/invalid indicator(s)".format(skipped),
              file=sys.stderr)
    if not grouped:
        print("no supported indicators found", file=sys.stderr)
        return 1

    import os
    os.makedirs(args.outdir, exist_ok=True)
    date_str = datetime.date.today().isoformat()
    written = []
    for itype, inds in sorted(grouped.items()):
        meta = FIELD_MAP[itype]
        sigma_path = os.path.join(args.outdir, meta["filename"] + ".yml")
        spl_path = os.path.join(args.outdir, meta["filename"] + ".spl")
        with open(sigma_path, "w", encoding="utf-8") as fh:
            fh.write(sigma_rule(itype, inds, args.author, date_str))
        with open(spl_path, "w", encoding="utf-8") as fh:
            fh.write(spl_search(itype, inds))
        written.extend([sigma_path, spl_path])

    for path in written:
        print("wrote {}".format(path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
