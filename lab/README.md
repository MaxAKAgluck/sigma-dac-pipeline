# Optional Local SIEM & Attack Validation Lab (`lab/`)

> **Note:** You do **not** need Docker to run linting, metadata validation, behavioral unit tests (`pytest`), or rule compilation. Those run natively in Python.

In Step 6, this directory will host an optional `docker-compose.yml` stack (e.g., OpenSearch / Wazuh or Elasticsearch + Kibana) plus Atomic Red Team test scenarios so you can validate compiled rules end-to-end against live ingested logs.
