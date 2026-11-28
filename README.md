# threat-intel-to-detections

A small, documented pipeline that turns threat-intel indicators into detection rules:

```
OpenCTI (feeds: AlienVault OTX, AbuseIPDB, URLhaus, MalwareBazaar, MITRE)
        │  GraphQL API
        ▼
opencti_export.py  ──►  indicators.json  ──►  ioc_to_sigma.py  ──►  Sigma rules + Splunk SPL
                                                              (pack layout, ready to copy
                                                               into detection-rule-packs)
```

**Status: lab/study project.** Everything here runs against a local Docker Compose OpenCTI lab and sample data. The generated rules are watchlist-style starting points, not production detections. Read "Honest limits" below before using any of it.

## Why this exists

Consuming feeds by reading them is passive. This repo is the "make it operational" step: indicators leave OpenCTI through its API and come out the other side as Sigma YAML and Splunk SPL in the same per-log-source pack layout as my [detection-rule-packs](https://github.com/ahmedsayed-sec/detection-rule-packs) library, so a new feed batch can become candidate detections in minutes.

## Repo layout

| Path | What it is |
|------|-----------|
| `src/opencti_export.py` | Pulls indicators from the OpenCTI GraphQL API into `indicators.json` (stdlib only) |
| `src/ioc_to_sigma.py` | Converts `indicators.json` into one Sigma rule + one SPL search per IOC type (stdlib only) |
| `tests/test_converter.py` | 9 unit tests incl. an end-to-end run (stdlib `unittest`, no pytest needed) |
| `samples/indicators.json` | Lab-only sample input (RFC 5737 IPs, `.example.com` domains, fake hashes) |
| `examples/` | Pre-generated output for the sample input: 2 Sigma rules + 2 SPL searches |
| `docs/architecture.md` | Pipeline diagram, component roles, connector matrix |

## Quickstart

### 1. Stand up OpenCTI (once)

Use the official Docker Compose deployment: [OpenCTI-Platform/docker](https://github.com/OpenCTI-Platform/docker) and the [installation docs](https://docs.opencti.io/latest/deployment/installation/). The short version: Docker + Docker Compose, set `vm.max_map_count=262144`, clone the compose repo, fill `.env` (admin email/password/token, `OPENCTI_ADMIN_TOKEN` as a UUIDv4, encryption key), `docker compose up -d`, log in at `http://localhost:8080`.

### 2. Enable free feeds

From the OpenCTI catalog (Data -> Ingestion -> Connectors), enable any of: **AlienVault OTX** (free API key), **AbuseIPDB** (free API key), **URLhaus** (no key), **MalwareBazaar** (no key), **MITRE Datasets** (no key). Wait until indicators appear under Observations -> Indicators. See `docs/architecture.md` for what each connector pulls and what credentials it needs.

### 3. Export indicators

```bash
cp .env.example .env   # fill OPENCTI_URL and OPENCTI_TOKEN (Profile -> API access)
export $(grep -v '^#' .env | xargs)
python3 src/opencti_export.py --output indicators.json --limit 500
```

### 4. Convert to detections

```bash
python3 src/ioc_to_sigma.py --input indicators.json --outdir output/opencti-iocs
ls output/opencti-iocs/   # *.yml (Sigma) + *.spl (Splunk)
```

### 5. Try it without OpenCTI

```bash
python3 src/ioc_to_sigma.py --input samples/indicators.json --outdir /tmp/demo
python3 -m unittest discover -s tests -v
```

## How the mapping works

`ioc_to_sigma.py` groups indicators by type (ipv4, ipv6, domain, url, sha256, md5) and emits one watchlist rule per type. The field each type matches on lives in `FIELD_MAP` at the top of the script:

| IOC type | Sigma field (default) | Default logsource | SPL fields tried |
|----------|----------------------|-------------------|------------------|
| ipv4/ipv6 | `dst_ip` | `category: network_connection` | `src_ip`, `dest_ip`, `dst`, `dest` |
| domain | `query` | `category: dns` | `query`, `dns_query`, `domain`, `cs_host` |
| url | `url` | `category: webserver` | `url`, `uri`, `cs_uri` |
| sha256/md5 | `Hashes` | `product: windows, category: process_creation` | `Hashes`, `file_hash`, `sha256`, `hash` |

Confidence from OpenCTI sets the Sigma `level` (<50 -> `low`, else `medium`), and `valid_until` is preserved as a comment so stale IOCs are visible.

## Honest limits

- **Field names are guesses.** Every environment logs differently (`dst_ip` vs `DestinationIp`, `query` vs `DNS Query`). Edit `FIELD_MAP` or the emitted YAML for your SIEM schema before enabling anything.
- **Watchlists are not analytics.** An IP-in-feed match is a lead, not a verdict. Shared hosting, CDNs and stale indicators will false-positive; the `valid_until` comment exists so you can prune.
- **Only simple STIX patterns.** `opencti_export.py` parses single-observable patterns (`[ipv4-addr:value = '...']` etc.) and skips composite AND/OR patterns rather than guessing.
- **Composite/TTP-based detection is out of scope (for now).** Behavioural rules from MITRE technique mappings live in the hand-written packs; this pipeline covers atomic IOCs.
- The SPL has never run against a production Splunk; it is written against documented field names and the Network_Traffic datamodel conventions.

## License

MIT
