# Usage & Examples

## 1. Generating Cloudflare / Nginx CSP Headers

```bash
pciscript-guard generate-csp-header \
  --endpoint-url https://sentinel.example/csp-report \
  --registry registry.json
```

## 2. Scanning Checkout HTML (`PCI 6.4.3`)

```bash
pciscript-guard scan-html \
  --html-file checkout.html \
  --registry registry.json
```

## 3. Ingesting W3C `report-to` CSP Violations

```bash
pciscript-guard ingest-csp-reports \
  --reports-file csp_reports.json \
  --registry registry.json
```

## 4. Tracking HTTP Header Drift & WORM Chain (`PCI 11.6.1`)

```bash
pciscript-guard diff-headers --baseline base.json --observed obs.json
pciscript-guard verify-worm --db audit.db
pciscript-guard export-qsa-bundle --merchant "Acme Store" --target-url https://shop.example/pay --db audit.db
```
