# security-lab/k3d/falco — the Falco sensor for the k3d attack-lab target

The k3d cluster itself belongs to the orchestrator (project hard rule): senior/red-team
agents never run `cluster-up.sh`/`cluster-down.sh`/`k3d cluster create|delete|stop`, and
never install anything onto that cluster (no `helm install`, no `kubectl apply`) from a
working block. This directory only prepares what the orchestrator's own Falco run would
load — nothing here is applied as part of this change.

- `values.yaml` — Helm values for the `falcosecurity/falco` chart, pinned to chart version
  `4.7.3` (install with `helm install falco falcosecurity/falco --version 4.7.3 -f
  values.yaml --set-file customRules.rules\.yaml=security-lab/k3d/falco/rules.yaml`; this
  version could not be checked against the live chart repository from this offline block —
  whoever runs the real install should confirm it is still current and that `values.yaml`'s
  keys still match that version's own schema before installing): `driver.kind:
  modern_ebpf` (needs BTF — confirmed present both on this host's kernel and inside a
  running k3d node, since Docker-based k3d shares the host kernel; plan A applies, not the
  no-BTF k8s-API-audit-only fallback) and the Kubernetes metadata collector enabled (every
  rule below reads `k8s.ns.name`/`k8s.pod.name`).
- `rules.yaml` — the custom rule file, loaded alongside Falco's own stock ruleset (which
  ships a general "Terminal shell in container" rule for the interactive case, but requires
  `proc.tty != 0`, so it misses a non-interactive `kubectl exec pod -- sh -c ...`; this
  file's own "Non-interactive shell spawned in the app namespace" rule closes that gap for
  the rest of the namespace). That rule allow-lists, by exact command line and never by pod
  alone, the two known-legitimate non-interactive shells already found under `deploy/k8s/`
  (checked against every `sh -c`/direct-shell-binary `command`/probe `exec` in that
  manifest tree; nothing else there execs a shell binary): Valkey's own container
  entrypoint and readiness probe, and the roles Job's one-shot `apply_roles.sh` run —
  without the allow-list the rule would raise a WARNING on every valkey pod every 10
  seconds and on every roles Job run; an unexpected shell running anything else in those
  same pods still raises it. The compiler-pod-specific group (shell exec -- interactive or
  not, network connection, a file opened outside `/work`) is scoped by
  `k8s.ns.name = "secrag"` and a `k8s.pod.name` prefix inside each rule's own condition —
  Falco's probe taps the whole node's syscalls regardless of namespace, so there is no
  Helm-values-level namespace filter to set.
- `backend/tests/security/test_falco_compiler_rules.py` — proves each custom rule's
  condition against a planted, synthetic stand-in event (see that file's own docstring for
  exactly what it does and does not prove); lives under `backend/tests/` so the gate and CI
  actually collect it.

## Boundary: the real compiler pod does not exist in this environment yet

The LaTeX compiler service these rules target has not been deployed anywhere this project
runs (no such Deployment exists in `deploy/k8s/` at the time this directory was written).
`rules.yaml` follows the manifest paths already planned for that future deployment
(`deploy/k8s/base/texcompile/**`, `docker/texcompile/**`) and assumes the pod will be named
`texcompile...`; whoever brings that pod up should check the `k8s.pod.name startswith`
prefix in the `tex_compiler_pod` macro in `rules.yaml` still matches, and should run these
rules against the real pod through an actual Falco process (not the synthetic stand-in
events the committed test uses) before relying on them.

## Pending heavy step (orchestrator schedules)

Installing Falco via Helm (pulling its image, running the DaemonSet, generating a real shell
exec inside a real or stand-in pod and reading Falco's own alert output) is a heavy,
cluster-mutating step this block does not take — consistent with how `../audit-policy.yaml`
was written without a `kubectl apply`, and with `docs/security/PENTEST_ROE.md` §3's "heavy
runs are scheduled by the orchestrator" rule.
