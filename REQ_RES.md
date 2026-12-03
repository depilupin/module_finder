# Request & Response Examples

Set your environment variables locally before running the examples:

```bash
export BASE_URL="https://scanner.yourdomain.com"
export PREFIX="<your-MODULE_FINDER_API_PREFIX>"
export API_KEY="<your-MODULE_FINDER_API_KEY>"
```

---

## 1. Health Check (`GET /health`)

```bash
curl -s "$BASE_URL/health"
```
```json
{"ok": true}
```

---

## 2. Queue a Batch (`POST /<prefix>/batch-request`)

### Full domain recon for multiple targets
```bash
curl -s -X POST "$BASE_URL/$PREFIX/batch-request" \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "targets": ["example.com", "target2.com"],
    "mode": "domain",
    "profile": "standard",
    "exclude_hosts": ["*.staging.example.com"],
    "headers": {"X-Bug-Bounty": "researcher-handle"}
  }'
```
Response (`202 Accepted`):
```json
{
  "batch_id": "4b9c8e12f1a04d28b0c1f4a32d6719aa",
  "count": 2,
  "scans": [
    {"scan_id": "7f3a12e89c4d41b2a091e2f345678901", "target": "example.com", "state": "queued"},
    {"scan_id": "9a1c34d21b8e4f90b123c4d567890123", "target": "target2.com", "state": "queued"}
  ]
}
```

### Direct URL parsing (`mode: "urls"`)
```bash
curl -s -X POST "$BASE_URL/$PREFIX/batch-request" \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "targets": ["https://example.com/package.json", "https://example.com/app.js"],
    "mode": "urls"
  }'
```

---

## 3. Check Status (`GET /<prefix>/status`)

```bash
# All scans
curl -s "$BASE_URL/$PREFIX/status" -H "X-API-Key: $API_KEY"

# Single batch
curl -s "$BASE_URL/$PREFIX/status?batch_id=4b9c8e12f1a04d28b0c1f4a32d6719aa" -H "X-API-Key: $API_KEY"
```
Response (`200 OK`):
```json
{
  "counts": {"running": 1, "left": 1, "done": 0, "failed": 0},
  "running": [
    {
      "scan_id": "7f3a12e89c4d41b2a091e2f345678901",
      "batch_id": "4b9c8e12f1a04d28b0c1f4a32d6719aa",
      "target": "example.com",
      "mode": "domain",
      "phase": "parsing",
      "progress": {
        "phase": "parsing",
        "counts": {"subdomains": 42, "live_hosts": 18, "files_found": 310, "blocked": 2},
        "parsing": {"js": {"done": 95, "total": 140}, "pkg": {"done": 2, "total": 2}},
        "registry": {"done": 0, "total": 0},
        "updated_at": 1731990120.4
      },
      "started_at": 1731990010.1
    }
  ],
  "left": [
    {
      "scan_id": "9a1c34d21b8e4f90b123c4d567890123",
      "batch_id": "4b9c8e12f1a04d28b0c1f4a32d6719aa",
      "target": "target2.com",
      "mode": "domain",
      "queue_position": 1,
      "created_at": 1731990005.0
    }
  ],
  "done": [],
  "failed": []
}
```

---

## 4. Stream Results (`GET /<prefix>/batch-get`)

*(Requesting a specific `scan_id` that is still `queued` or `running` returns `409 Conflict` until it finishes, unless `only=failures`.)*

```bash
# Everything completed so far (all targets)
curl -s "$BASE_URL/$PREFIX/batch-get" -H "X-API-Key: $API_KEY" > all_results.jsonl

# One target only
curl -s "$BASE_URL/$PREFIX/batch-get?target=example.com" -H "X-API-Key: $API_KEY" > example.jsonl

# Private / dependency-confusion findings only for one batch
curl -s "$BASE_URL/$PREFIX/batch-get?batch_id=4b9c8e12f1a04d28b0c1f4a32d6719aa&only=private" \
  -H "X-API-Key: $API_KEY" > private.jsonl

# Parse/download failures for one scan
curl -s "$BASE_URL/$PREFIX/batch-get?scan_id=7f3a12e89c4d41b2a091e2f345678901&only=failures" \
  -H "X-API-Key: $API_KEY" > failures.jsonl
```

### Example `only=all` JSONL (`application/x-ndjson`)
```jsonl
{"dependency": "@acme/internal-auth", "version": "^2.1.0", "ecosystem": "npm", "type": "package_json", "sourceEndpoint": "https://example.com/package.json", "isPublic": false, "classification": "SCOPED_PRIVATE_UNCLAIMED_ORG", "riskScore": 90, "riskTier": "CRITICAL", "riskReason": "private scoped package and its scope are unclaimed in the public registry; high confusion risk", "evidence": ["PACKAGE_JSON"], "vulnerabilities": [], "scan_id": "7f3a12e89c4d41b2a091e2f345678901", "target": "example.com"}
{"dependency": "lodash", "version": "4.17.15", "ecosystem": "npm", "type": "package_lock", "sourceEndpoint": "https://example.com/package-lock.json", "isPublic": true, "classification": "PUBLIC", "riskScore": 90, "riskTier": "CRITICAL", "riskReason": "public exploit available on Exploit-DB (CVE-2020-8203)", "evidence": ["PACKAGE_LOCK"], "vulnerabilities": [{"id": "GHSA-p6mc-m468-83gw", "aliases": ["CVE-2020-8203"], "summary": "Prototype Pollution in lodash", "severity": "HIGH", "exploitDbIds": ["48723"], "exploitDbUrls": ["https://www.exploit-db.com/exploits/48723"], "epss": 0.8721, "epssPercentile": 0.9942}], "scan_id": "7f3a12e89c4d41b2a091e2f345678901", "target": "example.com"}
```

### Example `only=private` JSONL (`application/x-ndjson`)
```jsonl
{"endpoint": "https://example.com/package.json", "package": "@acme/internal-auth", "ecosystem": "npm", "classification": "SCOPED_PRIVATE_UNCLAIMED_ORG", "riskScore": 90, "riskTier": "CRITICAL", "scan_id": "7f3a12e89c4d41b2a091e2f345678901", "target": "example.com"}
```

---

## 5. Free Disk Space (`DELETE /<prefix>/delete`)

```bash
# Delete all finished scans (leaves running scans untouched)
curl -s -X DELETE "$BASE_URL/$PREFIX/delete" -H "X-API-Key: $API_KEY"

# Cancel running scans, delete all scan outputs, and clear .cache/
curl -s -X DELETE "$BASE_URL/$PREFIX/delete?include_cache=true&force=true" -H "X-API-Key: $API_KEY"
```
Response (`200 OK`):
```json
{
  "deleted_scans": 3,
  "skipped_running": 0,
  "cache_cleared": true,
  "freed_bytes": 28419200,
  "freed_mb": 27.1
}
```
