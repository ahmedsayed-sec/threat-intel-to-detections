# Architecture

## Pipeline

```mermaid
flowchart LR
    subgraph Feeds["Upstream feeds (free)"]
        OTX[AlienVault OTX]
        AIPDB[AbuseIPDB]
        UH[URLhaus]
        MB[MalwareBazaar]
        MTRE[MITRE Datasets]
    end

    subgraph OpenCTI["OpenCTI (Docker Compose lab)"]
        CONN[Connectors]
        RMQ[(RabbitMQ)]
        WRK[Workers]
        API[GraphQL API :8080]
        ES[(Elasticsearch)]
        MIN[(MinIO)]
        RDS[(Redis)]
        CONN --> RMQ --> WRK --> API
        API --> ES
        API --> MIN
        API --> RDS
    end

    subgraph Pipeline["This repo"]
        EXP[opencti_export.py]
        CVT[ioc_to_sigma.py]
    end

    OUT[(Sigma .yml + Splunk .spl<br/>pack layout)]
    PACKS[detection-rule-packs library]

    Feeds --> CONN
    API -->|indicators, GraphQL| EXP --> CVT --> OUT --> PACKS
```

## What each part does

| Component | Role |
|-----------|------|
| Connectors | Pull feed data into OpenCTI (external import) or enrich existing entities |
| RabbitMQ | Message bus between connectors, workers and the platform |
| Workers | Async processing of connector output into the knowledge graph |
| GraphQL API | The single door into OpenCTI; `opencti_export.py` reads indicators here |
| Elasticsearch / MinIO / Redis | Storage: knowledge graph, files, cache/queues |
| `opencti_export.py` | Pages `indicators(first: n, after: cursor)`, parses simple STIX patterns, writes `indicators.json` |
| `ioc_to_sigma.py` | Groups by IOC type and renders watchlist Sigma + SPL using `FIELD_MAP` |

## Connector matrix (the feeds this pipeline expects)

| Connector | Type | What flows in | Credentials | Notes |
|-----------|------|---------------|-------------|-------|
| AlienVault OTX | EXTERNAL_IMPORT | Pulses: IPs, domains, URLs, hashes | Free OTX API key | Good general-purpose first feed |
| AbuseIPDB | EXTERNAL_IMPORT | Reported abusive IPs + confidence | Free API key | Confidence maps to Sigma `level` here |
| URLhaus | EXTERNAL_IMPORT | Malware distribution URLs | none | High-signal URL feed |
| MalwareBazaar | EXTERNAL_IMPORT | Malware hashes (md5/sha256) | none | Pairs with hash watchlist rules |
| MITRE Datasets | EXTERNAL_IMPORT | ATT&CK techniques, groups, software | none | Context, not IOCs; used by hand-written packs |

Full catalog: [OpenCTI integrations / Filigran hub](https://filigran.io/solutions/ecosystem/). Enable connectors under Data -> Ingestion -> Connectors in the OpenCTI UI; each needs `CONNECTOR_ID` (a UUID) and its API key set in the compose environment.

## Data contracts

`indicators.json` (the handoff between the two scripts):

```json
[
  {
    "type": "ipv4 | ipv6 | domain | url | sha256 | md5",
    "value": "the indicator",
    "source": "feed name",
    "confidence": 0-100,
    "valid_until": "ISO-8601 or null"
  }
]
```

Unsupported types are skipped with a warning, not guessed at.
