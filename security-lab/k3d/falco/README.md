# security-lab/k3d/falco — the Falco sensor for the k3d attack-lab target

The k3d cluster itself belongs to the orchestrator (project hard rule): senior/red-team
agents never run `cluster-up.sh`/`cluster-down.sh`/`k3d cluster create|delete|stop`, and
never install anything onto that cluster (no `helm install`, no `kubectl apply`) from a
working block. This directory only prepares what the orchestrator's own Falco run would
load — nothing here is applied as part of this change.

- `values.yaml` — Helm values for the `falcosecurity/falco` chart: `driver.kind:
  modern_ebpf` (needs BTF — confirmed present both on this host's kernel and inside a
  running k3d node, since Docker-based k3d shares the host kernel; plan A applies, not the
  no-BTF k8s-API-audit-only fallback) and the Kubernetes metadata collector enabled (every
  rule below reads `k8s.ns.name`/`k8s.pod.name`).
- `rules.yaml` — the custom rule file, loaded alongside Falco's own stock ruleset (which
  already ships a general "Terminal shell in container" rule — no override needed for the
  plain "a shell was spawned somewhere in the cluster" signal). The custom group here is the
  LaTeX-compiler-pod-specific set (shell exec, network connection, a file opened outside
  `/work`), scoped by `k8s.ns.name = "secrag"` and a `k8s.pod.name` prefix inside each
  rule's own condition — Falco's probe taps the whole node's syscalls regardless of
  namespace, so there is no Helm-values-level namespace filter to set.
- `tests/test_compiler_rules.py` — proves each custom rule's condition against a planted,
  synthetic stand-in event (see that file's own docstring for exactly what it does and does
  not prove).

## Boundary: the real compiler pod does not exist in this environment yet

The LaTeX compiler service these rules target has not been deployed anywhere this project
runs (no such Deployment exists in `deploy/k8s/` at the time this directory was written).
`rules.yaml` assumes it will follow this codebase's own `app.kubernetes.io/name` +
`deploy/k8s/base/<component>/` directory-naming convention and be named `tex-compiler`;
whoever brings that pod up should check the `k8s.pod.name startswith` prefix in `rules.yaml`
still matches, and should run these rules against the real pod through an actual Falco
process (not the synthetic stand-in events the committed test uses) before relying on them.

## Pending heavy step (orchestrator schedules)

Installing Falco via Helm (pulling its image, running the DaemonSet, generating a real shell
exec inside a real or stand-in pod and reading Falco's own alert output) is a heavy,
cluster-mutating step this block does not take — consistent with how `../audit-policy.yaml`
was written without a `kubectl apply`, and with `docs/security/PENTEST_ROE.md` §3's "heavy
runs are scheduled by the orchestrator" rule.
