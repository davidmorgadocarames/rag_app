# security-lab/k3d — k3d as a second target, with log collection (T22.0.7)

The k3d cluster itself belongs to the orchestrator (project hard rule, F84): senior/red-team
agents never run `cluster-up.sh`/`cluster-down.sh`/`k3d cluster create|delete|stop`. This
directory only prepares the config the orchestrator's cluster loads when Phase 22's k3d
rounds start — nothing here is applied tonight (`kubectl apply` is also out of scope for this
block's no-PC-load rule).

- `audit-policy.yaml` — the k8s API audit policy (T22.0.7: "k8s API audit enabled by a k3s
  argument", `PHASE_PLANNING.md` 22.0). Brought up with k3d's own
  `--k3s-arg "--kube-apiserver-arg=audit-policy-file=/etc/k3s/audit-policy.yaml@server:*"`
  (and a matching `--kube-apiserver-arg=audit-log-path=...`) — the orchestrator wires the
  exact flags into `scripts/k8s/cluster-up.sh` when it starts a k3d run for Phase 22 (that
  script is orchestrator-owned; this file only supplies the policy content).
- Falco is the other log-collection sensor here (`T22.0.6`, a different block,
  `22-blue-baseline`) — this block only recorded the BTF pre-check Falco's modern eBPF probe
  needs (`scripts/attack/check_btf.sh`, run tonight: **BTF present** on this host's kernel,
  `/sys/kernel/btf/vmlinux` exists — no plan-B/DEBT row needed here).

## Caldera RAM measurement (T22.0.7, deferred)

DEC-092/P3: Caldera's RAM must be measured (> 3 GB → tell the user, C9) before it is ever run
in `22-r2`. That measurement needs a running Caldera container against the orchestrator's k3d
cluster — a heavy step (`docker run`/`kubectl apply`), out of scope for this no-PC-load block.
Pending heavy run (orchestrator schedules): pull the pinned Caldera image, run it once
isolated, read `docker stats`'s memory figure, record it here and tell the user if it exceeds
3 GB.
