# CrowdStrike Falcon → Zafran Integration

A Starlark integration that pulls CrowdStrike Falcon hosts and vulnerabilities
and maps them into Zafran `InstanceData` and `Vulnerability` messages.

## Repository contents

- `crowdstrike.star` — main integration script
- `test_mapping.star` — offline mapping test using sample payloads

## Overview

This integration:

- authenticates to CrowdStrike using OAuth2 client credentials
- fetches hosts from `/devices/combined/devices/v1`
- fetches vulnerabilities from `/spotlight/combined/vulnerabilities/v1`
- maps records into Zafran proto models
- emits instances and vulnerabilities for Zafran ingestion

The implementation uses combined CrowdStrike endpoints so each page returns
most of the data needed without extra entity lookup calls.

## Parameters

| Name              | Required | Default                            | Description |
| ----------------- | :------: | ---------------------------------- | ----------- |
| `api_url`         | ✓        | `https://api.crowdstrike.com`      | CrowdStrike API base URL |
| `api_key`         | ✓        | —                                  | OAuth2 client ID |
| `api_secret`      | ✓        | —                                  | OAuth2 client secret |
| `hosts_filter`    |          | `""` (no filter)                 | FQL filter for hosts endpoint |
| `vulns_filter`    |          | `created_timestamp:>'2000-01-01'`  | FQL filter for vulnerabilities endpoint |
| `hosts_page_size` |          | `1000`                             | Hosts page size (1–10000) |
| `vulns_page_size` |          | `1000`                             | Vulnerabilities page size (1–5000) |

> CrowdStrike Spotlight requires at least one filter. The default is
> `created_timestamp:>'2000-01-01'`.

### Required CrowdStrike API client scopes

- `Hosts: read`
- `Vulnerabilities: read`

### Common cloud URLs

- `https://api.crowdstrike.com`
- `https://api.us-2.crowdstrike.com`
- `https://api.eu-1.crowdstrike.com`
- `https://api.laggar.gcw.crowdstrike.com`

## Running locally

Use your Zafran Starlark runner and point it at `crowdstrike.star`:

```bash
./starlark-runner -script crowdstrike.star \
  -params "api_url=https://api.us-2.crowdstrike.com,api_key=YOUR_CLIENT_ID,api_secret=YOUR_CLIENT_SECRET" \
  -output results.json
```

For a smoke test, reduce page sizes and add a filter:

```bash
./starlark-runner -script crowdstrike.star \
  -params "api_url=...,api_key=...,api_secret=...,hosts_page_size=10,vulns_page_size=10,vulns_filter=status:'open'%2Bcve.severity:'CRITICAL'"
```

## Offline mapping test

`test_mapping.star` validates the mapping logic without making HTTP calls.
It uses embedded sample payloads and verifies the output structure.

```bash
./starlark-runner -script test_mapping.star -output /tmp/cs_test.json
```

## Notes

- The integration flushes records once at the end so vulnerabilities and their
  hosts are emitted in the same batch.
- No incremental sync state is implemented; runs pull the configured data slice
  from scratch.
- The current implementation does not include retry/backoff for rate limits.
