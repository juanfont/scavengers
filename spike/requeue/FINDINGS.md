# Requeue spike findings

8 December 2026. k3s v1.37.3+k3s1 and Kueue v0.21.0 on three-node clusters in Docker, three clusters side by side. Two agents per cluster carry one fake `nvidia.com/gpu` each and the class label `fake-1g`. Kueue runs `deploy/kueue/kueue-v0.21.0.yaml` unchanged, so `waitForPodsReady` is `timeout: 120s`, `recoveryTimeout: 30s`, `backoffBaseSeconds: 5`, `backoffMaxSeconds: 60`. One team with one ClusterQueue and one LocalQueue, shaped like `KueueObjects`.

Two backoffs stack. The Job controller's pod backoff counts failures the podFailurePolicy ignores, and Kueue's requeue backoff counts every `PodsReadyTimeout` eviction. The controller can keep both flat. It removes the Job controller's tracking finalizer from the reclaimed pod when it marks it, then sets the Workload inactive and active again.

## Setup

The Job is `jobspec.Build`, what `scav run` submits, with backoffLimit 6 and the `scav.dev/Reclaimed` Ignore rule. The reclaim is done directly, not by the real agent and controller. The test kills every tenant container on the node with `crictl stop -t 0`, which is the agent's CRI `StopContainer` with timeout 0, then calls `controller.MarkReclaimed`, the production marking code. The mark landed 240 to 310 ms after the kill, or 1.3 s and 2.3 s with `RQ_LAG`. Before the kill the test does what the controller does for a held machine, the `scav.dev/held` taint and one card less of quota. Release removes both.

The real agent and controller weren't used because the integration harness has one machine and scenario A needs two cards.

- Scenario A. Both cards lend. The Job is reclaimed and its replacement must run on the other card. The old card is released once the replacement runs. Delay is from the kill to the replacement Running.
- Scenario B. The second card stays held and quota is one card. Each reclaim holds the only card for 60 s, then releases it. Delay is from the release to the next pod Running.

Between reclaims the Job runs 15 s past Kueue's `PodsReady`. Pod Running is polled every 100 ms.

## Results

Delay in seconds for reclaims 1 to 7. Lag is the time from the kill to the controller's actions.

| Run | Lag | 1 | 2 | 3 | 4 | 5 | 6 | 7 | failed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A, current | 0.3 s | 11.8 | 20.8 | 40.8 | 80.7 | 161.0 | 320.9 | 632.0 | 0 |
| B, current | 0.3 s | 2.5 | 2.5 | 2.5 | 21.0 | 100.8 | 261.1 | 571.8 | 0 |
| A, delete the pod once counted | 0.3 s | 11.5 | 21.0 | 40.8 | 81.1 | 160.8 | 320.8 | stopped | 0 |
| A, remove finalizer | 0.3 s | 3.8 | 3.9 | 3.8 | 3.8 | 3.7 | 3.8 | 3.8 | 0 |
| B, remove finalizer | 0.3 s | 2.5 | 2.6 | 2.5 | 12.3 | 32.1 | 31.8 | 32.1 | 0 |
| B, remove finalizer, Kueue backoff 1 s to 5 s | 0.3 s | 2.5 | 2.4 | 2.2 | 2.5 | 2.5 | 2.6 | 2.5 | 0 |
| A, deactivate and reactivate | 0.3 s | 3.9 | 2.8 | 2.9 | 2.8 | 2.9 | 2.8 | 2.9 | 0 |
| B, deactivate and reactivate | 0.3 s | 2.4 | 2.5 | 2.6 | 2.6 | 2.5 | 2.6 | 2.6 | 0 |
| A, both | 0.3 s | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 0 |
| B, both | 0.3 s | 2.5 | 2.5 | 2.7 | 2.4 | 2.5 | 2.6 | 2.7 | 0 |
| A, remove finalizer | 1.3 s | 4.3 | 4.2 | 4.7 | 4.1 | 4.8 | 4.0 | 4.6 | 0 |
| A, deactivate and reactivate | 1.3 s | 4.7 | 4.3 | 4.5 | 4.4 | 3.9 | 4.2 | 4.0 | 0 |
| A, both | 1.3 s | 4.6 | 4.3 | 4.7 | 4.1 | 3.7 | 3.9 | 4.8 | 0 |
| B, both | 1.3 s | 2.5 | 2.7 | 2.7 | 2.6 | 2.4 | 2.5 | 2.6 | 0 |
| A, remove finalizer | 2.3 s | 4.7 | 3.9 | 11.3 | 4.4 | 3.8 | 3.8 | 4.0 | 0 |
| A, deactivate and reactivate | 2.3 s | 10.9 | 21.0 | 40.8 | 80.9 | stopped | | | 1 |

The current settings reproduce the hardware run. The seventh reclaim in B waited 9.5 minutes after release, the hardware run 10.5. The runs marked stopped were ended once the doubling was plain.

Both together pass at 0.3 s and 1.3 s, under 5 s in A and under 3 s in B on every reclaim, with no retry used.

## What causes the delay

**The Job controller backs off on ignored failures.** `syncJob` (`pkg/controller/job/job_controller.go:1049`) filters ignored failures only out of `status.failed`, through `nonIgnoredFailedPodsCount`. The same unfiltered `newFailedPods` go to `newBackoffRecord` (`backoff_utils.go:93`), which adds them to `failuresAfterLastSuccess`. `manageJob` (`job_controller.go:1826`) then waits out `getRemainingTimeForFailuresCount` (`backoff_utils.go:255`), 10 s doubled per failure since the last success, capped at 10 minutes by `MaxJobPodFailureBackOff`. Scenario A's 10, 20, 40, 80, 160, 320 and 600 s are that sequence. The cap is 10 minutes in 1.37, not the 6 minutes the Kueue spike assumed. Per-index backoff counts ignored failures too, see `getIndexAbsoluteFailureCount` in `indexed_job_utils.go:422`.

No Job spec field changes this. The record lives in memory, keyed by the Job, and is only dropped when the Job is deleted or finishes. Suspend and resume keep it. `podReplacementPolicy` defaults to `Failed` whenever `podFailurePolicy` is set (`pkg/apis/batch/v1/defaults.go:60`), and `TerminatingOrFailed` isn't allowed with it, so that knob has nothing to give. Deleting the pod after the Job controller has counted it changes nothing.

**The Job controller ignores a pod without its finalizer.** `getValidPodsWithFilter` (`job_controller.go:2028`) skips pods that lack `batch.kubernetes.io/job-tracking`, so such a pod never reaches `newBackoffRecord` or `status.failed`. A failed pod isn't active either, so the Job makes its replacement at once. The Job controller relies on this itself. `deleteJobPods` (`job_controller.go:1262`) removes the finalizer before it deletes a pod, which is why pods deleted on suspend are never failures.

**Kueue backs off on every PodsReadyTimeout.** Once the Job has been ready, losing its pod sets `PodsReady=False` with reason `WaitForRecovery`. After `recoveryTimeout`, `reconcileNotReadyTimeout` (`pkg/controller/core/workload_controller.go:1393`) evicts the Workload and calls `workload.UpdateRequeueState` (`pkg/workload/workload.go:971`), which sets `requeueAt` to now plus 5 s doubled per eviction, capped at 60 s. The count never resets by itself. In B with the finalizer removed, the delay after a 60 s hold is that backoff less the 30 s already spent, so 10 s at the fourth eviction and 30 s from the fifth. With the current settings the two backoffs feed each other. A Job readmitted while its pod backoff still runs gets no pod within `timeout`, is evicted again, and its requeue count climbs faster than the reclaims, 11 evictions for 7 reclaims in B.

**Deactivation resets Kueue's count.** `reconcileInactive` (`workload_controller.go:923`) clears `status.requeueState` while `spec.active` is false. Setting it back to true requeues the Workload with reason `Reactivated` and no backoff, in `reconcileActive` (`workload_controller.go:762`). Kueue's job reconciler suspends the Job on the `Deactivated` eviction (`pkg/controller/jobframework/reconciler.go:799`), which also releases the quota at once instead of after 30 s.

**Deactivation alone also fixed A, as a side effect.** Suspending the Job makes the Job controller delete its active pods through `deleteJobPods`, which removes the finalizer first. If that happens before the kubelet reports the killed pod `Failed`, the pod counts as deleted, never as failed. The chain is longer than one pod patch, through a Workload patch, a Kueue reconcile, a Job update and a Job sync. At 2.3 s it lost every race, the backoff doubled, and one reclaim used a retry. The finalizer patch at 2.3 s lost once in seven and still used no retry.

## Recommended mechanism

On each reclaimed pod the controller does three things, in this order.

1. Remove `batch.kubernetes.io/job-tracking` from the pod's finalizers, with a UID precondition. This keeps A flat. It has the same window as the condition, about 2 s from the kill.
2. Patch `scav.dev/Reclaimed`, as now. When step 1 loses the race, this still keeps the retry.
3. Set `spec.active: false` on the pod's Workload, the one whose owner reference is the pod's Job. Wait until Kueue reports the `Evicted` condition with reason `Deactivated` or the Job is suspended, then set `spec.active: true`. This keeps B flat and frees the quota at once.

What it needs:

- RBAC. `patch` on `pods` in tenant namespaces, beside the `pods/status` it has, and `get`, `list`, `watch` and `patch` on `workloads.kueue.x-k8s.io`.
- Controller changes. Steps 1 and 2 fit inside `OnReclaim`'s one-second window. Step 3 must not run in the agent's request. It goes on a queue the controller works through, and it must survive a controller restart, or a Workload stays inactive forever. Mark the Workload with an annotation before deactivating it, and reactivate every Workload in a tenant namespace that carries the annotation and is inactive. Never reactivate a Workload without it, since an admin or Kueue's `backoffLimitCount` may have deactivated it.
- No Job spec change. `podFailurePolicy` stays, as the fallback for a late finalizer patch.
- No agent change. The report already carries each pod's namespace, name and UID.

Step 3 puts the Job at the back of its queue, since requeuing uses the eviction timestamp. The current behaviour does the same after 30 s.

Two cheaper options are weaker. Deactivation alone kept every run flat up to 1.3 s but failed at 2.3 s. Removing the finalizer and cutting Kueue's backoff to 1 to 5 s kept B flat, but it also takes the backoff away from Jobs that time out for their own reasons, like a slow image pull, and Kueue still holds the quota for 30 s after each reclaim.

## Not covered

- The real agent and controller. The kill and the mark make the same calls, but the report's trip over the tailnet isn't in these numbers. Past about 2 s the finalizer patch and the condition both lose.
- Reclaims with the API server down. Steps 1 to 3 can't run, the failure is counted, and the backoff record grows. A Job's next reclaim after that waits at least 20 s.
- A kube-controller-manager restart, which drops the in-memory backoff record.
- Holds shorter than `recoveryTimeout`. Kueue doesn't evict then, so step 3 only frees the quota sooner.
- Jobs with more than one pod. Admission allows only `parallelism: 1` and `completions: 1`, so deactivating a Workload stops only the reclaimed pod.
- Fair sharing and preemption while a reclaimed Workload is inactive.

## Running it

The images directory needs the k3s air-gap bundle, `busybox.tar` and `kueue.tar`, as in `test/integration/README.md`.

```
S=$(mktemp -d)
spike/requeue/up.sh /path/to/images $S
RQ_KUBECONFIG=$S/kubeconfig RQ_MODE=unfinalize+deactivate \
  go test -tags integration -v -timeout 120m -run 'TestScenarioA|TestScenarioB' ./spike/requeue/
```

`RQ_MODE` is `baseline`, `unfinalize`, `deactivate`, `delete`, `delete-now` or `delete-wl`, joined with `+`. `RQ_LAG` waits between the kill and the controller's actions, `RQ_HOLD` sets B's hold, default 60 s, and `RQ_PREFIX` names another cluster's containers, default `rq`. Run one test per cluster at a time, since each deletes every Job in `team-a`. `kueue-config.sh` changes `waitForPodsReady` and restarts Kueue. The sandbox this ran in couldn't reach the containers' network, so the test dials the API server through `docker exec` and `stdiobridge`. Five clusters at once ran out of inotify instances, three worked. Clean up with `docker rm -f` on the `rq-*` containers and `docker network rm scav-requeue-rq`.
