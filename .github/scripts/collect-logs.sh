#!/bin/sh
# Copies the logs of the integration containers into the directory in $1.
# The workflows set SCAV_IT_KEEP so the containers outlive the tests.
out=${1:-logs}
mkdir -p "$out"
for c in $(docker ps -a --filter name=scav-it- --format '{{.Names}}'); do
	docker logs "$c" > "$out/$c.docker.log" 2>&1
	for f in /var/log/scav-agent.log /var/log/scav-server.log; do
		docker exec "$c" cat "$f" > "$out/$c.$(basename "$f")" 2>/dev/null || rm -f "$out/$c.$(basename "$f")"
	done
done
