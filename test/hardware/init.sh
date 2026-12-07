#!/bin/sh
# PID 1 of the server container. It moves the container's processes into a
# child cgroup so k3s can use the controllers, then runs scav-server in
# managed mode, which sets up the host and starts k3s.
mkdir -p /sys/fs/cgroup/init
for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null; done
sed -e 's/ / +/g' -e 's/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
exec /opt/scav/bin/scav-server serve -c /etc/scav-server/config.yml >> /var/log/scav-server.log 2>&1
