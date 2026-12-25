# Upgrading to Wazuh or Elastic (ELK)

This Mini-SIEM is deliberately engineered to run smoothly on a **~30–150 MB RAM** footprint (even on a 4–8 GB laptop). When you move to a lab host or VM with **16 GB+ RAM**, every concept transfers cleanly to enterprise stacks:

| Mini-SIEM Concept | Wazuh Equivalent | Elastic Stack Equivalent |
| --- | --- | --- |
| `siem/parsers.py` | Wazuh Decoders (`/var/ossec/etc/decoders/`) | Ingest Pipelines / Logstash Grok |
| `siem/storage.py` (SQLite WAL) | OpenSearch / Wazuh Indexer | Elasticsearch |
| `rules/*.yaml` | Wazuh Rules (`local_rules.xml`) | Elastic Detection Rules (EQL / KQL) |
| `siem/collector.py` (`FileTailer`) | Wazuh Agent (`ossec.conf`) | Filebeat / Elastic Agent |
| `config/suricata/local.rules` | Suricata `eve.json` fed into Wazuh Agent | Suricata Elastic Integration |
| `siem/alerting.py` (Discord/Slack/HMAC) | Wazuh Integratord (`custom-discord`) | Kibana Alerting Actions / Connectors |
| `siem/static/` SOC Dashboard | Wazuh Dashboard | Kibana Security Solution |

## Migration Steps
1. Keep **Suricata** and `config/suricata/local.rules` — both Wazuh and Elastic ingest `eve.json` natively.
2. Convert `rules/*.yaml` logic into Sigma rules (`sigma-cli`), which compiles automatically to Elasticsearch, OpenSearch, Splunk, and Microsoft Sentinel queries.
3. Point your production hosts' `rsyslog`/Filebeat/Wazuh Agent forwarders at the new cluster and test with the same benign baseline vs attack playbooks before turning on paging alerts.
