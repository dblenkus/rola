#!/bin/sh
# Starts or stops a stack's RDS instance; power.tf runs it when the stack is switched on or
# off. It waits until the instance has settled as available or stopped, then changes it only
# if it is not already in the wanted state, so it is safe to run again. "start" returns once
# the instance accepts connections; "stop" returns once stopping has begun.
#
# Usage: db-power.sh start|stop <db-instance-identifier>
# The AWS CLI reads the profile and the Region from AWS_PROFILE and AWS_REGION.
set -eu

usage() {
	echo "usage: $0 start|stop <db-instance-identifier>" >&2
	exit 2
}

[ "$#" -eq 2 ] || usage
action=$1
instance=$2
case $action in
start | stop) ;;
*) usage ;;
esac

status() {
	aws rds describe-db-instances --db-instance-identifier "$instance" \
		--query 'DBInstances[0].DBInstanceStatus' --output text
}

# Starting, stopping, a backup or a modification must finish first: RDS refuses to start or
# stop an instance in any other state. 120 checks 30 seconds apart wait for up to an hour.
checks=0
while :; do
	current=$(status)
	case $current in
	available | stopped) break ;;
	esac
	checks=$((checks + 1))
	if [ "$checks" -ge 120 ]; then
		echo "$instance is still $current after an hour; giving up." >&2
		exit 1
	fi
	echo "$instance is $current; waiting for it to settle."
	sleep 30
done

case $action:$current in
start:stopped)
	echo "Starting $instance."
	aws rds start-db-instance --db-instance-identifier "$instance" >/dev/null
	aws rds wait db-instance-available --db-instance-identifier "$instance"
	echo "$instance is available."
	;;
stop:available)
	echo "Stopping $instance."
	aws rds stop-db-instance --db-instance-identifier "$instance" >/dev/null
	;;
*)
	echo "$instance is already $current."
	;;
esac
