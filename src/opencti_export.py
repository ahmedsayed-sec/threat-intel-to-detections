#!/usr/bin/env python3
"""opencti_export.py - pull indicators out of a lab OpenCTI instance.

Queries the OpenCTI GraphQL API for STIX Cyber Observable indicators
(IPv4, IPv6, domain, URL, SHA-256, MD5) and writes them as the JSON list
that ioc_to_sigma.py reads.

Stdlib only (urllib). Tested against a local Docker Compose OpenCTI lab;
the GraphQL query is plain OpenCTI API, no private endpoints.

Usage:
    export OPENCTI_URL=http://localhost:8080
    export OPENCTI_TOKEN=<your API token>
    python3 opencti_export.py --output samples/indicators.json [--limit 500]

Token: Profile -> API access in the OpenCTI web UI. Keep it in the
environment, never in the repo.
"""

import argparse
import json
import os
import ssl
import sys
import urllib.request

QUERY = """
query Indicators($first: Int, $after: ID) {
  indicators(first: $first, after: $after, orderBy: created_at, orderMode: desc) {
    edges {
      node {
        id
        pattern
        pattern_type
        valid_until
        confidence
        createdBy { name }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

# STIX pattern lhs -> our IOC type
PATTERN_TYPES = {
    "ipv4-addr": "ipv4",
    "ipv6-addr": "ipv6",
    "domain-name": "domain",
    "url": "url",
    "file": "hash",
}

HASH_KEYS = {"SHA-256": "sha256", "MD5": "md5"}


def graphql(url, token, query, variables, insecure=False):
    body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    req = urllib.request.Request(
        url.rstrip("/") + "/graphql",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
        },
        method="POST",
    )
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if "errors" in payload:
        raise RuntimeError("GraphQL errors: {}".format(payload["errors"]))
    return payload["data"]


def parse_pattern(pattern):
    """Extract (ioc_type, value) from a simple STIX pattern string.

    Handles the common single-observable patterns OpenCTI indicators use:
      [ipv4-addr:value = '1.2.3.4']
      [domain-name:value = 'bad.example.com']
      [url:value = 'http://bad.example.com/x']
      [file:hashes.'SHA-256' = 'abcd...']
    Returns None for anything more complex (AND/OR composite patterns).
    """
    if not pattern or " AND " in pattern or " OR " in pattern:
        return None
    for stix_type, ioc_type in PATTERN_TYPES.items():
        prefix = "[" + stix_type + ":"
        if not pattern.startswith(prefix):
            continue
        if stix_type == "file":
            for hash_name, hash_type in HASH_KEYS.items():
                # both quoted and bare hash keys appear in the wild:
                # [file:hashes.'SHA-256' = '...'] and [file:hashes.SHA-256 = '...']
                for marker in ("hashes.'{}' = '".format(hash_name),
                               "hashes.{} = '".format(hash_name)):
                    if marker in pattern:
                        value = pattern.split(marker, 1)[1].split("'", 1)[0]
                        return hash_type, value
            return None
        marker = "value = '"
        if marker in pattern:
            value = pattern.split(marker, 1)[1].split("'", 1)[0]
            return ioc_type, value
    return None


def export_indicators(url, token, limit, insecure=False):
    out = []
    after = None
    while len(out) < limit:
        page_size = min(100, limit - len(out))
        data = graphql(url, token, QUERY, {"first": page_size, "after": after},
                       insecure=insecure)
        conn = data["indicators"]
        for edge in conn["edges"]:
            node = edge["node"]
            parsed = parse_pattern(node.get("pattern") or "")
            if not parsed:
                continue
            ioc_type, value = parsed
            out.append({
                "type": ioc_type,
                "value": value,
                "source": (node.get("createdBy") or {}).get("name", "opencti"),
                "confidence": node.get("confidence"),
                "valid_until": node.get("valid_until"),
            })
        page = conn["pageInfo"]
        if not page["hasNextPage"]:
            break
        after = page["endCursor"]
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", required=True)
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--insecure", action="store_true",
                        help="skip TLS verification (self-signed lab only)")
    args = parser.parse_args(argv)

    url = os.environ.get("OPENCTI_URL", "http://localhost:8080")
    token = os.environ.get("OPENCTI_TOKEN")
    if not token:
        parser.error("set OPENCTI_TOKEN in the environment")

    indicators = export_indicators(url, token, args.limit, insecure=args.insecure)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(indicators, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print("wrote {} indicators to {}".format(len(indicators), args.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
