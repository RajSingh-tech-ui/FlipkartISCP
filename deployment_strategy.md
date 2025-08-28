# Deployment Strategy — Project Guardian 2.0 (short)

(Place the longer deployment text here — this file contains the gateway+daemonset hybrid plan:
- Regex at API gateway (WASM/Envoy/Kong) for low-latency
- Fluent Bit/DaemonSet with NER sidecar for deeper log inspection
- Admin UI last-mile masking, encrypted audit store for legal access
- Canary rollouts and monitoring metrics (scanned, redacted, FP reports)
)
