# Manager

cicd-sensor-manager is the component for operating cicd-sensor across multiple runners and projects.

The manager is the central point for config delivery, rule delivery, log ingest, and output routing.
Agent-to-manager communication is carried over HTTP/1.1 or HTTP/2.

```mermaid
flowchart LR
    AGENT["cicd-sensor Agent"]
    MANAGER["cicd-sensor-manager"]
    CLOUD["Cloud Outputs<br/>S3 / GCS / Azure Blob / Pub/Sub"]
    SIEM["SIEM"]

    AGENT -->|"FetchConfig"| MANAGER
    AGENT -->|"IngestLog"| MANAGER
    MANAGER -->|"Store / Stream"| CLOUD
    CLOUD --> SIEM

    classDef cicdSensor fill:#ecfdf5,stroke:#0f766e,color:#134e4a,stroke-width:1.5px;
    class AGENT,MANAGER cicdSensor
```

## When to use it

The Manager is the only path that ships logs off the runner and the single point of central, real-time fleet management.

- **Required** for machine runner and Kubernetes runner deployments. Config, rules, and log delivery all go through the Manager.
- **Required** to ship Summary, Detection, or Runtime Event Logs anywhere — including from GitHub-hosted runners — and to distribute organization-wide rules from a central source.
- **Optional** only in GitHub-hosted runner standalone mode, which produces report and attestation artifacts in the job itself with repository-local config.

## Deployment model

cicd-sensor-manager is a stateless config server and log router.
It does not require a persistent database or local queue. Replicas with the same config, rule bundle, tokens, and cloud credentials can be scaled horizontally.

For production, prefer running the manager as a container or serverless workload on cloud services instead of manually placing it on a VM.
This keeps it stateless, easy to scale, and close to the cloud-side outputs it writes to.

| Target | Notes |
| --- | --- |
| AWS Lambda | Use the provided Lambda container image. AWS only pulls from its own container registry (ECR), so mirror the `ghcr.io` image to ECR or push the image there directly. |
| ECS / Fargate | Uses the standard manager container image. AWS only pulls from its own container registry (ECR), so mirror the `ghcr.io` image to ECR or push the image there directly. Pass config / rules / tokens through file mounts, secrets, or environment variables. |
| Kubernetes | Uses the standard manager container image. Run it as a Deployment with Service / Ingress. Pass config / rules through ConfigMap, Secret, or mounted volume. |
| Cloud Run | Uses the standard manager container image. Use service accounts / Workload Identity for GCS and Pub/Sub integration. Cloud Run only pulls from Google's container registry (Artifact Registry), so mirror the `ghcr.io` image to Artifact Registry or push the image there directly. |

Public container images are distributed through GitHub Packages.

| Image | Purpose |
| --- | --- |
| `ghcr.io/cicd-sensor/cicd-sensor-manager` | Standard deployment for ECS, Kubernetes, Cloud Run, and similar targets |
| `ghcr.io/cicd-sensor/cicd-sensor-manager-lambda` | Deployment with the AWS Lambda adapter |

See [cicd-sensor GitHub Packages](https://github.com/orgs/cicd-sensor/packages?repo_name=cicd-sensor) for the package list.

The manager does not terminate TLS directly.
Design HTTPS / TLS, authentication boundaries, and private network exposure with cloud-side components such as a load balancer, ingress, API Gateway, service mesh, or private network.
Use HTTPS for production deployments.
Plain HTTP is supported for trusted private networks where the network boundary is the accepted protection, and the Agent logs `manager_url_insecure_scheme` when configured with an HTTP Manager URL.

### Hosted manager (third party)

Hosting the manager yourself is not the only option. A third-party service can run the manager for you, and the Agent or the Action points at it through `manager-url` / `manager-token` exactly as it would for a self-hosted manager.

Takumi Runner by GMO Flatt Security works as a hosted cicd-sensor Manager: it terminates the Agent's config fetch and log ingest, and adds the vendor's own threat detection and trace analysis over the collected logs. See the vendor's integration guide ([English](https://shisho.dev/docs/r/202608-takumi-runner-cicd-sensor-integration/) / [Japanese](https://shisho.dev/docs/ja/r/202608-takumi-runner-cicd-sensor-integration/)) for setup. It is a separate commercial product, not operated by the cicd-sensor project.

<sub>Other vendors and services are equally welcome to integrate with cicd-sensor; any service can operate a manager the same way.</sub>

<sub>When cicd-sensor is pointed at a third-party hosted manager, the logs and events it collects are sent to that vendor's service.</sub>

## Network requirements

Allow outbound HTTPS from the manager to the following hosts when baseline rules are enabled.

| Host | Purpose |
| --- | --- |
| `ghcr.io` | Fetch baseline rule bundles |
| `quay.io` | Fetch baseline rule bundles |
| `registry.gitlab.com` | Fetch baseline rule bundles |
| `tuf-repo-cdn.sigstore.dev` | Fetch the Sigstore root certificates used for baseline rule signature verification |

When using Manager, Agents do not connect to these hosts directly.
Agents connect to the Manager, and the Manager fetches and verifies baseline rules unless `disable_baseline_rules` is set.

## Startup files

The manager reads a startup config file and an optional rule bundle file.
Their file locations can be specified by flags or environment variables.

| File | Flag | Environment variable | Required |
| --- | --- | --- | --- |
| manager config | `--config-file /etc/cicd-sensor/manager.yaml` | `CICD_SENSOR_MANAGER_CONFIG_FILE=/etc/cicd-sensor/manager.yaml` | yes |
| rule bundle | `--rules-file /etc/cicd-sensor/rules.yaml` | `CICD_SENSOR_MANAGER_RULES_FILE=/etc/cicd-sensor/rules.yaml` | no |

When both a flag and an environment variable are set, the flag wins.
If neither `--rules-file` nor `CICD_SENSOR_MANAGER_RULES_FILE` is set, the manager starts without a custom rule bundle.

```sh
export CICD_SENSOR_MANAGER_CONFIG_FILE=/etc/cicd-sensor/manager.yaml
export CICD_SENSOR_MANAGER_RULES_FILE=/etc/cicd-sensor/rules.yaml
export CICD_SENSOR_MANAGER_TOKEN=sk_cs_...

cicd-sensor-manager
```

## Manager token

The built-in cicd-sensor Manager authenticates Agents with `sk_cs_` bearer tokens.
Do not write tokens into the config file; pass them through environment variables or token files.

Generate a token for the built-in Manager with `cicd-sensorctl` (third-party Manager implementations may define their own token format and provisioning workflow).

```sh
cicd-sensorctl token generate
```

Manager side:

```sh
export CICD_SENSOR_MANAGER_TOKEN=sk_cs_...
cicd-sensor-manager \
  --config-file /etc/cicd-sensor/manager.yaml \
  --rules-file /etc/cicd-sensor/rules.yaml
```

Agent side:

```sh
export CICD_SENSOR_MANAGER_TOKEN=sk_cs_...
cicd-sensor agent start \
  --provider github \
  --runner machine \
  --manager-url https://cicd-sensor-manager.example.com
```

For rotation, the manager can accept up to two tokens.
With environment variables, use `CICD_SENSOR_MANAGER_TOKEN` and `CICD_SENSOR_MANAGER_TOKEN_2`.
With token files, specify `--manager-token-file` up to two times.

## manager.yaml

Minimal config that actually persists logs. Defines one S3 sink and routes
all three log types to it:

```yaml
bind:
  address: "0.0.0.0"
  port: 8080

default_max_alerts_per_rule: 10
disable_baseline_rules: false
monitor_mode: false
redact_process_args: true

sinks:
  s3-out:
    type: aws_s3
    uri: s3://cicd-sensor-prod/cicd-sensor/
    region: ap-northeast-1

logs:
  summary:
    sink: s3-out
  detection:
    sink: s3-out
  runtime_event:
    sink: s3-out
```

The manager reads `manager.yaml` once at process start. Changing these
settings requires a manager restart.

For richer routing (per-log-kind destinations, multiple sinks), see
[Log routing](#log-routing).

| Setting | Purpose | Default | Reload behavior |
| --- | --- | --- | --- |
| `bind` | Manager listen address and port. `bind.port` must be in 0-65535. | `address: "0.0.0.0"`, `port: 8080` | Manager restart |
| `default_max_alerts_per_rule` | Default per-rule Detection Log limit for rules that do not set `max_alerts`. Use 1-100 to set a value; omit it or set 0 to use the system default. | `10` | Manager restart |
| `disable_baseline_rules` | Disable cicd-sensor baseline rule fetch/prepend when using the manager. Custom rule bundles from `--rules-file` are still served. | `false` | Manager restart |
| `monitor_mode` | Treat `terminate` rules as `detect` rules. Use this for first rollout or collection-only operation without job stopping. | `false` | Manager restart |
| `redact_process_args` | Redact credential-like values and shorten long process arguments before the Agent sends Detection and Runtime Event Logs to the manager. Set to `false` only when the manager sinks are approved to receive captured process arguments. Agent-direct outputs remain redacted. | `true` | Manager restart |
| `sinks` | Physical cloud output destinations, such as S3, GCS, Azure Blob, or Pub/Sub. | none | Manager restart |
| `logs` | Mapping from each manager-ingested `log_type` to one configured sink. `runtime_event` also accepts [flush settings](#runtime-event-buffering). | none | Manager restart |

The custom rule bundle is configured separately with `--rules-file` or
`CICD_SENSOR_MANAGER_RULES_FILE`. The manager rechecks that file on each
`FetchConfig` request, so rule bundle changes do not require a restart.

## Log routing

When logs are aggregated through the manager, define `sinks` and `logs`.
`sinks` define physical destinations, and `logs` maps each log type to one sink.

```yaml
sinks:
  gcs-summary:
    type: google_storage
    uri: gs://cicd-sensor-prod/cicd-sensor/

  pubsub-detection:
    type: google_pubsub
    project_id: security-prod
    topic: cicd-sensor-detection

  pubsub-runtime-event:
    type: google_pubsub
    project_id: security-prod
    topic: cicd-sensor-runtime-event

logs:
  summary:
    sink: gcs-summary
  detection:
    sink: pubsub-detection
  runtime_event:
    sink: pubsub-runtime-event
```

Supported log types:

| Log type | Purpose |
| --- | --- |
| `summary` | Job summary generated at finalize time |
| `detection` | Detection stream for rule hits |
| `runtime_event` | Runtime events for incident response and forensics |

Each log type takes one `sink`.
Use this mapping to choose patterns such as storing all logs in one GCS destination, streaming only Detection Logs to Pub/Sub, or retaining Runtime Event Logs in object storage.

### Sink settings

| Sink type | Required settings | Optional settings | Notes |
| --- | --- | --- | --- |
| `aws_s3` | `uri`, `region` | `use_path_style` | `uri` is an `s3://...` object-storage URI. Include any desired object key path in the URI. Set `use_path_style: true` to use path-style addressing (`endpoint/bucket`) instead of virtual-hosted-style (`bucket.endpoint`); see [AWS (S3)](#aws-s3) for targeting S3-compatible stores. |
| `google_storage` | `uri` | | `uri` is a `gs://...` object-storage URI. Include any desired object key path in the URI. |
| `azure_blob` | `uri` | | `uri` is an `https://<account>.blob.core.windows.net/<container>/...` blob URL. Include any desired object key path in the URI. |
| `google_pubsub` | `project_id`, `topic` | | Publishes one plain JSON record per message. |

Store logs in GCS:

```yaml
sinks:
  gcs-prod:
    type: google_storage
    uri: gs://cicd-sensor-prod/cicd-sensor/

logs:
  summary:
    sink: gcs-prod
  detection:
    sink: gcs-prod
  runtime_event:
    sink: gcs-prod
```

Store logs in Azure Blob Storage:

```yaml
sinks:
  azure-prod:
    type: azure_blob
    uri: https://mystorageaccount.blob.core.windows.net/cicd-sensor-logs/cicd-sensor/

logs:
  summary:
    sink: azure-prod
  detection:
    sink: azure-prod
  runtime_event:
    sink: azure-prod
```

Send logs to Pub/Sub:

```yaml
sinks:
  pubsub-detection:
    type: google_pubsub
    project_id: security-prod
    topic: cicd-sensor-detection

  pubsub-runtime-event:
    type: google_pubsub
    project_id: security-prod
    topic: cicd-sensor-runtime-event

logs:
  detection:
    sink: pubsub-detection
  runtime_event:
    sink: pubsub-runtime-event
```

### Runtime Event buffering

The Agent buffers Runtime Event Logs separately for each job, so buffer memory scales with the number of concurrent jobs on a node.
It sends a job's buffer to the Manager when the buffer reaches a size threshold or when an interval passes, whichever comes first.

To reduce Agent memory on nodes that run many jobs at once, lower the threshold:

```yaml
logs:
  runtime_event:
    sink: s3-out
    flush_threshold_bytes: 33554432   # 32 MiB
    flush_interval_seconds: 30
```

Both settings are optional. Each accepts a value from 1 up to the default for the sink type:

| Setting | Purpose | Default and maximum for S3, GCS, and Azure Blob | Default and maximum for Pub/Sub |
| --- | --- | --- | --- |
| `flush_threshold_bytes` | Uncompressed log bytes to buffer per job before sending | `134217728` (128 MiB) | `262144` (256 KiB) |
| `flush_interval_seconds` | Longest time to buffer logs before sending | `60` | `5` |

The Manager doesn't start if a value is out of range, or if either setting is on `summary` or `detection`.
The Agent sends those logs immediately.

With the 128 MiB default, plan for about 290 MiB of Agent memory per busy job, in addition to what the Agent uses when idle.
The following peaks are for the log buffers of six concurrent jobs, each generating 8,000 records of 1.4 KB per second:

| `flush_threshold_bytes` | Peak memory for six jobs | Approximate memory per job |
| --- | --- | --- |
| 128 MiB (default) | 1,711 MiB | 290 MiB |
| 16 MiB | 306 MiB | 50 MiB |

A lower threshold sends more requests to the Manager and writes more, smaller objects to the bucket.
While the Manager is slow or unreachable, the Agent also queues up to 65,536 records per job outside the buffer, and drops new records when that queue is full.

### Sink authentication

The manager authenticates to each cloud sink using the cloud SDK's standard credential discovery. Configure credentials via the runtime environment — do not write any credentials into `manager.yaml`. Cloud credentials are held only by the manager process; the Agent does not receive them.

#### Google Cloud (GCS, Pub/Sub)

The manager uses [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials).
On GKE / GCE, grant access with Workload Identity or an attached service account. In other environments, use the standard runtime mechanism such as `GOOGLE_APPLICATION_CREDENTIALS`.

#### AWS (S3)

The manager uses the [AWS default credentials provider chain](https://docs.aws.amazon.com/sdkref/latest/guide/standardized-credentials.html).
On EKS / ECS / EC2, grant access with an IAM role attached to the workload (EKS Pod Identity / IRSA, ECS task role, or EC2 instance profile). In other environments, use the standard runtime mechanism such as `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` environment variables or the shared credentials file (`~/.aws/credentials`).

To send logs to an S3-compatible object store instead of AWS S3, set the standard `AWS_ENDPOINT_URL_S3` environment variable to the store's endpoint. Stores that require path-style requests (for example a self-hosted MinIO) also need `use_path_style: true` on the sink.

#### Azure (Blob)

The manager uses the [Azure default credential chain](https://learn.microsoft.com/azure/developer/go/azure-sdk-authentication).
On AKS / Azure VMs, grant access with Workload Identity or a managed identity. In other environments, use the standard runtime mechanism such as `AZURE_CLIENT_ID` / `AZURE_TENANT_ID` / `AZURE_CLIENT_SECRET`.
