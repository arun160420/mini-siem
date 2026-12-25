# Stage 3 Blueprint: Multi-Tenant SaaS & Enterprise Scale

Mini-SIEM currently runs as a lean, single-node open-source tool backed by **SQLite WAL**. If you later grow into a hosted SaaS serving multiple independent customers or >5,000 events/sec, migrate cleanly along these boundaries:

```mermaid
flowchart LR
    A["HTTPS Edge Forwarders\n(Tenant API keys)"] --> B["Stateless Ingest API\n(FastAPI / Go)"]
    B --> C["Durable Queue\n(NATS / Redis Streams / Kafka)"]
    C --> D["Stream Workers\n(Parse + Detect + Enrich)"]
    D --> E["ClickHouse / OpenSearch\n(High-volume events, TTL)"]
    D --> F["PostgreSQL\n(Orgs, Users, RBAC, Alerts, Audit)"]
    D --> G["Alert Dispatcher\n(Retries + Dead-Letter Queue)"]
    F --> H["Web Dashboard\n(OIDC/SSO + Tenant Switcher)"]
```

## Key Changes Required
1. **Tenant Isolation (`org_id`):** Add `org_id` foreign key + PostgreSQL Row-Level Security (RLS) on every metadata table; scope every ClickHouse/OpenSearch index/partition and API key to one `org_id`.
2. **Decoupled Ingestion:** Buffer incoming batches in Redis Streams / NATS / Kafka so traffic spikes never stall detection or drop events.
3. **Cold/Hot Event Storage:** Move raw events from SQLite to ClickHouse or OpenSearch with automated ILM/TTL retention policies and compression.
4. **Enterprise Identity:** Add OIDC / SAML 2.0 SSO (Keycloak / Auth0 / Okta) and per-org webhook destinations, quotas, and billing hooks.
5. **High Availability & Observability:** Run multiple stateless replicas behind a load balancer, scrape `/metrics` into Prometheus/Grafana, and wire PagerDuty/Opsgenie for pipeline lag alerts.
