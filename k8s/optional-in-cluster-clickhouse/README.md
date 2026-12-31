# Optional: ClickHouse inside the cluster (NOT used by default)

These manifests were the original design (in-cluster ClickHouse StatefulSet, the `migrate` Job that created the schema and users, and their NetworkPolicies).
They are kept for reference only, because ClickHouse now runs on its own VM. To use them again: apply `05-clickhouse-config.yaml`, `20-clickhouse.yaml`, `30-migrate.yaml`
and `08-clickhouse-networkpolicies.yaml`; set `CLICKHOUSE_URL` in `siem-config` to `http://clickhouse:8123`; replace the `ipBlock` egress rules in `manifests/08-networkpolicies.yaml`
with the original `podSelector: app=clickhouse` rule; restore the `CH_ADMIN_PASSWORD` secret (`gen-secrets.sh` no longer creates it); and re-add the `wait-for-migrate` init containers
if you want the services to wait for the Job. None of this has been tested.
