# Kueue spike findings

5 December 2026. Kueue v0.21.0 on k3s v1.37.3+k3s1, three nodes in Docker. Two agents carry one fake `nvidia.com/gpu` each and the class label `node-restriction.kubernetes.io/scav-gpu-class=rtx4090-24g`. Team quotas were set by hand, the way the controller would set them.

The design's Kueue layout works on the pinned version, and all five prototype questions have an answer. A reclaim can stop costing a Job retry with a custom pod condition, as long as the controller sets it within about a second of the kill.

## Layout

`cluster/queues.yaml` validates against the v0.21.0 CRDs, which store `v1beta2`. In `v1beta2` the cohort field is `cohortName`. The layout has one ResourceFlavor per class, selected by the controller-owned label, one ClusterQueue per team in cohort `org` covering cpu, memory and GPU, and a LocalQueue named `default` per team namespace. `cluster/kueue-v0.21.0.yaml` is the release manifest with the configuration below and `imagePullPolicy: IfNotPresent`.

```yaml
waitForPodsReady: {timeout: 120s, recoveryTimeout: 30s, requeuingStrategy: {timestamp: Eviction, backoffBaseSeconds: 5, backoffMaxSeconds: 60}}
manageJobsWithoutQueueName: true
managedJobsNamespaceSelector: {matchLabels: {scav.dev/tenant: "true"}}
fairSharing: {preemptionStrategies: [LessThanOrEqualToFinalShare, LessThanInitialShare]}
integrations: {frameworks: ["batch/job"]}
```

## Results

| Question | Result |
| --- | --- |
| kubectl bypass | Holds. A Job with no queue label goes to the namespace's LocalQueue named `default` and uses the team's quota. Where no `default` exists it stays suspended, even with `suspend: false` set |
| Queue promise | Holds. Team A runs 31.9 s after submitting, with team B borrowing every card and ignoring SIGTERM for its 30 s of grace |
| Quota below usage, own team | Running workloads stay. Nothing new is admitted. Kueue reports the excess as borrowed from a cohort that has nothing to lend |
| Quota below usage, borrower | Nothing is evicted until someone asks. When team A asks for 1 card, Kueue preempts both of team B's workloads, because the cohort's capacity is 1 |
| Displaced Job, free card elsewhere | Replacement runs on the other card 12.3 s after the kill. 10 s of that is the Job controller's pod backoff |
| Displaced Job, no free card | `waitForPodsReady` evicts the Workload 32 s after the kill, with `PodsReadyTimeout`. It's readmitted and running 4.6 s after the machine is released |
| Reclaim without using a retry, DisruptionTarget | Fails. Every reclaim counted |
| Reclaim without using a retry, custom condition `scav.dev/Reclaimed` | Works when patched before the kill, or up to 1 s after it, 5 of 5 runs each. At 2 s, 2 of 5 |

## What we learned

**Unlabelled Jobs land in the `default` queue.** That's friendlier than the design's "stays suspended" and just as safe, since the namespace only reaches its own ClusterQueue. Keep the `default` LocalQueue, and change the admission rule's wording to match.

**Quota that follows capacity works.** Lowering `nominalQuota` never evicts anything by itself. The side effect is that a borrower over capacity is evicted in full when the owner's team asks, which is right when the held machine's pods are already dead. When the quota dropped because a node went unreachable and its pods are still running behind a partition, Kueue preempts more than it strictly needs to. It's bounded, and it fits the retry-safe contract.

**Each reclaim adds the Job controller's backoff to the displacement.** Pod backoff starts at 10 s and doubles per failure, capped at 6 minutes. A Job reclaimed four times waits 80 s before its next pod. That sits on top of `recoveryTimeout` when no card is free.

**DisruptionTarget can't mark a reclaim.** Kubelet owns that condition type and resets it to `False` while it still manages the pod. Patched 3 s after the kill it survives, but by then the failure has been counted. Every run counted the reclaim.

**A custom condition does mark a reclaim.** `podFailurePolicy` accepts any condition type in `onPodConditions`, and kubelet leaves a type it doesn't own alone. With `action: Ignore` on `scav.dev/Reclaimed`, a reclaimed pod doesn't count against `backoffLimit` and its replacement runs on another card. The condition has to reach the pod before the Job controller looks at the failure, which in these runs was reliable up to 1 s after the kill and a coin toss at 2 s.

That keeps reclaim local-first. The agent kills, then reports to the controller, which patches the condition onto the pods it killed. With the control plane reachable that's a few tens of milliseconds, well inside the window. With it unreachable, the patch comes late and the retry is counted, which is the behaviour the design already accepts.

What it needs:

- The controller gets `pods/status` patch rights in tenant namespaces.
- `scav run` writes the `podFailurePolicy` rule, and admission requires it, so a hand-written Job gets the same treatment.
- Tenants can't patch pod status, or they could mark their own crashes as reclaims. RBAC already says Jobs only.
- The agent's report needs the IDs of the pods it killed. The CRI labels carry pod name and namespace.

## Not covered

- Whether the Job controller's pod backoff applies to ignored failures. The replacement took 11.1 s, which suggests it does.
- Fair sharing between two borrowing teams. Only one team borrowed here.
- CPU and memory quota following the machines, and the slot size check.
- `lendingLimit`, which belongs to the lending hours feature in v0.2.

## Running it

```
spike/kueue/cluster/up.sh <airgap-images-dir> spike/kueue/cluster/kueue-v0.21.0.yaml
docker exec -i kq-srv kubectl apply -f - < spike/kueue/cluster/queues.yaml
spike/kueue/tests/t-bypass.sh
spike/kueue/tests/t-queue-promise.sh
spike/kueue/tests/t-quota-drop.sh
spike/kueue/tests/t-displaced.sh
spike/kueue/tests/t-retry-count.sh
spike/kueue/tests/t-retry-custom-condition.sh
spike/kueue/tests/t-retry-after-kill.sh
```

The images dir needs the k3s air-gap bundle, `busybox.tar`, and `kueue.tar` from `docker save registry.k8s.io/kueue/kueue:v0.21.0`.
