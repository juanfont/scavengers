# Kueue

`kueue-v0.21.0.yaml` is the Kueue v0.21.0 release manifest with Scavengers' configuration in its controller config.

scav-server applies it at start when `k3s.managed` is set. To apply it by hand, run `kubectl apply --server-side -f kueue-v0.21.0.yaml`, then pin the `kueue-controller-manager` Deployment to the server node. On a k3s server it can instead be copied into `/var/lib/rancher/k3s/server/manifests`, which k3s applies on its own.
