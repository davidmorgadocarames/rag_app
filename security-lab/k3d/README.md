# security-lab/k3d — k3d as a second target, with log collection

The k3d cluster itself belongs to the orchestrator (project hard rule): senior/red-team
agents never run `cluster-up.sh`/`cluster-down.sh`/`k3d cluster create|delete|stop`. This
directory only prepares the config the orchestrator's cluster loads when the k3d attack
rounds start — nothing here is applied as part of this change (`kubectl apply` is also out of
scope for this working mode).

- `audit-policy.yaml` — the k8s API audit policy ("k8s API audit enabled by a k3s
  argument", per this project's own lab plan), scoped to the app's own namespace
  (`secrag`) — see the file's own header for exactly which rules narrow and why. Brought up
  with k3d's own
  `--k3s-arg "--kube-apiserver-arg=audit-policy-file=/etc/k3s/audit-policy.yaml@server:*"`
  (and a matching `--kube-apiserver-arg=audit-log-path=...`) — the orchestrator wires the
  exact flags into `scripts/k8s/cluster-up.sh` when it starts a k3d run for this lab (that
  script is orchestrator-owned; this file only supplies the policy content).
  `backend/tests/security/test_k3d_audit_policy.py` proves the policy's structure (YAML
  parse only, no cluster involved); it lives under `backend/tests/` so the gate and CI
  actually collect it.
- `falco/` — the other log-collection sensor here: Helm values + a custom rule file, see
  `falco/README.md`. `scripts/attack/check_btf.sh`'s BTF pre-check was re-run both on this
  host's kernel and inside a running k3d node container directly (Docker-based k3d shares the
  host kernel) — **BTF present in both** (`/sys/kernel/btf/vmlinux` exists), so Falco's modern
  eBPF probe applies; no plan-B/debt row needed here.

## Caldera RAM measurement (deferred)

Caldera's RAM must be measured (if it exceeds a few GB, tell the user) before it is ever run
against the orchestrator's k3d cluster. That measurement needs a running Caldera container
against the orchestrator's k3d cluster — a heavy step (`docker run`/`kubectl apply`), out of
scope for this working mode.
Pending heavy run (orchestrator schedules): pull the pinned Caldera image, run it once
isolated, read `docker stats`'s memory figure, record it here and tell the user if it exceeds
a few GB.
