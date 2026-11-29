#!/usr/bin/env bash
# Deploys a published release to a stack. The deploy workflow runs it, and an operator can run
# it from a laptop. It runs the migrations as a one-off task, rolls the service out to the
# release, registers the job family from it, tags both images as released to the stack and
# checks that the site answers.
#
# Usage: deploy.sh dev|production <commit sha>
# The AWS CLI reads the credentials and the Region from the standard AWS environment
# (AWS_PROFILE and AWS_REGION on a laptop). When MIGRATION_TASK_FILE is set, the migration
# task's ARN is written to that file while the task runs, so that a cancelled workflow can
# stop it.
#
# Exit codes: 0 deployed; 1 failed after something changed; 2 refused before any change.
#
# The log of the workflow is public: the script prints no task definitions, ARNs, service
# events or container output, and AWS text only with account IDs and ARNs redacted.
set -euo pipefail

usage() {
	echo "usage: $0 dev|production <commit sha>" >&2
	echo "The deploy was refused: wrong arguments." >>"${GITHUB_STEP_SUMMARY:-/dev/null}" || true
	exit 2
}

[ "$#" -eq 2 ] || usage
env=$1
sha=$2
case $env in
dev | production) ;;
*) usage ;;
esac
[[ $sha =~ ^[0-9a-f]{40}$ ]] || usage

for tool in aws jq curl; do
	if ! command -v "$tool" >/dev/null; then
		echo "$0 needs $tool." >&2
		exit 2
	fi
done

export AWS_PAGER=""

# The names as infra/modules/stack/locals.tf derives them; change them together.
name="rola-$env"
cluster=$name
service="$name-app"
app_template_family="$name-app-template"
job_template_family="$name-job-template"
migrate_family="$name-migrate"
app_family="$name-app"
job_family="$name-job"
log_group="/rola/$env/app"
repositories=(rola-backend rola-frontend)
release_tag="release-$env-$sha"

# Copies a template into a release: the family renamed, every image tagged with the commit.
# The $ names are jq's variables.
# shellcheck disable=SC2016
render='
.taskDefinition
| del(.taskDefinitionArn, .revision, .status, .requiresAttributes, .compatibilities, .registeredAt, .registeredBy, .deregisteredAt)
| .family = $family
| .containerDefinitions |= map(
    if (.image | test("^[^@]+:[^:/@]+$")) then .image |= sub(":[^:/@]+$"; ":" + $tag)
    else error("container \(.name) has an image without a tag") end)
'

workdir=$(mktemp -d)
aws_error="$workdir/aws-error"
changed=false
failed=false
outcome=""
# What a failure at the current step leaves behind; fail appends it to its message.
aftermath=""
migration_task=""
task_id=""

# Replaces ARNs and every run of 12 digits, the length of an AWS account ID.
redact() {
	sed -E -e "s/arn:aws[a-z-]*:[^[:space:]\"',)]*/<arn>/g" -e 's/[0-9]{12}/<redacted>/g'
}

# Runs the AWS CLI. Its errors name accounts and ARNs, so a failure prints them redacted.
aws_call() {
	if aws "$@" 2>"$aws_error"; then
		return 0
	fi
	redact <"$aws_error" | sed -e '/^[[:space:]]*$/d' -e 's/^/AWS CLI: /' >&2
	return 1
}

# Exits 2 while nothing has changed and 1 afterwards.
fail() {
	failed=true
	outcome="$1${aftermath:+ $aftermath}"
	echo "$outcome" >&2
	if $changed; then
		exit 1
	fi
	exit 2
}

# In the background, so that a trap runs as soon as a signal arrives.
pause() {
	sleep "$1" &
	wait $!
}

stop_migration() {
	echo "Stopping migration task $task_id."
	if aws_call ecs stop-task --cluster "$cluster" --task "$migration_task" \
		--reason "The deploy stopped." --query 'task.lastStatus' --output text >/dev/null; then
		migration_task=""
		if [ -n "${MIGRATION_TASK_FILE:-}" ]; then
			rm -f "$MIGRATION_TASK_FILE"
		fi
	else
		echo "Could not stop migration task $task_id; stop it by hand." >&2
	fi
}

on_exit() {
	status=$?
	# A second signal must not cut the cleanup short; the AWS CLI below inherits this.
	trap '' INT TERM HUP
	if [ -n "$migration_task" ]; then
		stop_migration
	fi
	rm -rf "$workdir"
	if [ "$status" -ne 0 ] && ! $failed; then
		# set -e stopped the script at a command that prints no message of its own.
		outcome="The deploy stopped at an unexpected error.${aftermath:+ $aftermath}"
		echo "$outcome" >&2
		if $changed; then status=1; else status=2; fi
	fi
	if [ "$status" -eq 0 ]; then
		summary="Deployed \`$sha\` to $env."
	else
		summary="The deploy of \`$sha\` to $env failed: $outcome"
	fi
	echo "$summary" >>"${GITHUB_STEP_SUMMARY:-/dev/null}" || true
	exit "$status"
}
trap on_exit EXIT
trap 'fail "The deploy was interrupted."' INT TERM HUP

# Registers <family> from <template>, with the release tag, and sets $registered to
# family:revision.
register_release() {
	local template=$1 family=$2
	aws_call ecs describe-task-definition --task-definition "$template" --output json \
		>"$workdir/template.json" || fail "Could not read the task definition $template."
	jq --arg family "$family" --arg tag "$sha" "$render" "$workdir/template.json" \
		>"$workdir/$family.json" || fail "Could not render $family from $template."
	changed=true
	registered=$(aws_call ecs register-task-definition --cli-input-json "file://$workdir/$family.json" \
		--query "join(':', [taskDefinition.family, to_string(taskDefinition.revision)])" \
		--output text) || fail "Could not register $family."
	echo "Registered $registered."
}

# Both images must exist before anything changes.
for repository in "${repositories[@]}"; do
	if ! aws_call ecr describe-images --repository-name "$repository" --image-ids "imageTag=$sha" \
		--query 'imageDetails[0].imageDigest' --output text >/dev/null; then
		if grep -q ImageNotFoundException "$aws_error"; then
			fail "$repository:$sha is not published."
		fi
		fail "Could not look up $repository:$sha."
	fi
done
echo "Both images of $sha are published."

aws_call ecs describe-services --cluster "$cluster" --services "$service" \
	--query 'services[0].{status: status, loadBalancers: length(loadBalancers), desiredCount: desiredCount, network: networkConfiguration}' \
	--output json >"$workdir/service.json" || fail "Could not read the service $service."
if [ "$(jq -r '.status // "missing"' "$workdir/service.json")" != ACTIVE ]; then
	fail "The service $service is not active."
fi
# The service is attached to the load balancer only while the stack is switched on.
if [ "$(jq -r '.loadBalancers' "$workdir/service.json")" -eq 0 ]; then
	fail "The $env stack is switched off: its database is stopped. Switch it on first."
fi
desired_count=$(jq -r '.desiredCount' "$workdir/service.json")
jq '.network' "$workdir/service.json" >"$workdir/network.json"

aftermath="The service and the job family still run the previous release."
register_release "$job_template_family" "$migrate_family"
migrate_revision=$registered

cat >"$workdir/overrides.json" <<'EOF'
{"containerOverrides": [{"name": "job", "command": ["sh", "-c", "python manage.py migrate --noinput && python manage.py createcachetable"]}]}
EOF
aws_call ecs run-task --cluster "$cluster" --task-definition "$migrate_revision" \
	--launch-type FARGATE --network-configuration "file://$workdir/network.json" \
	--overrides "file://$workdir/overrides.json" \
	--query '{task: tasks[0].taskArn, failure: failures[0].reason}' --output json \
	>"$workdir/run.json" || fail "Could not start the migration task."
if [ "$(jq -r '.failure // empty' "$workdir/run.json")" != "" ] ||
	[ "$(jq -r '.task // empty' "$workdir/run.json")" = "" ]; then
	echo "ECS did not start the migration task: $(jq -r '.failure // "no reason"' "$workdir/run.json" | redact)." >&2
	fail "Could not start the migration task."
fi
migration_task=$(jq -r '.task' "$workdir/run.json")
task_id=${migration_task##*/}
if [ -n "${MIGRATION_TASK_FILE:-}" ]; then
	printf '%s\n' "$migration_task" >"$MIGRATION_TASK_FILE"
fi
echo "Running migrations in task $task_id."

# 90 checks 10 seconds apart wait for about 15 minutes; on_exit stops a task left running.
# One unreadable check is no verdict, because the next may succeed: only 5 in a row end the
# deploy.
checks=0
unread=0
while :; do
	if aws_call ecs describe-tasks --cluster "$cluster" --tasks "$migration_task" \
		--query "tasks[0].{status: lastStatus, exitCode: containers[?name=='job'] | [0].exitCode, stopCode: stopCode, reason: stoppedReason}" \
		--output json >"$workdir/task.json"; then
		unread=0
		task_status=$(jq -r '.status // "unknown"' "$workdir/task.json")
		if [ "$task_status" = STOPPED ]; then
			break
		fi
		echo "Waiting for the migrations: task $task_id is $task_status."
	else
		unread=$((unread + 1))
		if [ "$unread" -ge 5 ]; then
			fail "Could not read migration task $task_id."
		fi
		echo "Could not read migration task $task_id; trying again."
	fi
	checks=$((checks + 1))
	if [ "$checks" -ge 90 ]; then
		fail "Migration task $task_id did not finish within 15 minutes."
	fi
	pause 10
done
migration_task=""
if [ -n "${MIGRATION_TASK_FILE:-}" ]; then
	rm -f "$MIGRATION_TASK_FILE"
fi
exit_code=$(jq -r '.exitCode // empty' "$workdir/task.json")
if [ "$exit_code" != 0 ]; then
	echo "Migration task $task_id ended with exit code ${exit_code:-none}: $(jq -r '"\(.stopCode // "no stop code"), \(.reason // "no reason")"' "$workdir/task.json" | redact)." >&2
	echo "An administrator reads its output with:" >&2
	echo "  aws logs tail $log_group --since 1d --log-stream-name-prefix job/job/$task_id" >&2
	fail "The migrations failed."
fi
echo "Migrations finished."

aftermath="The database is migrated; the service and the job family still run the previous release."
register_release "$app_template_family" "$app_family"
app_revision=$registered
# The desired count stays as it is: OpenTofu sets it when the stack is switched on or off.
primary=$(aws_call ecs update-service --cluster "$cluster" --service "$service" \
	--task-definition "$app_revision" \
	--query "service.deployments[?status=='PRIMARY'] | [0].id" --output text) ||
	fail "Could not update the service."
aftermath="ECS may still complete the rollout. The job family still runs the previous release, and the images may carry no release tag: run the deploy again."
if [ -z "$primary" ] || [ "$primary" = None ]; then
	fail "The service has no primary deployment of $app_revision."
fi
echo "Rolling out $app_revision."

# 100 checks 15 seconds apart wait for about 25 minutes. As for the migration task, only 5
# unreadable checks in a row end the deploy.
checks=0
unread=0
seen=false
while :; do
	if aws_call ecs describe-services --cluster "$cluster" --services "$service" \
		--query 'services[0].deployments[].{id: id, status: status, rolloutState: rolloutState, reason: rolloutStateReason, running: runningCount, desired: desiredCount}' \
		--output json >"$workdir/deployments.json"; then
		unread=0
		rollout=$(jq -r --arg id "$primary" '
			(. // []) as $all
			| ($all | map(select(.id == $id)) | first) as $d
			| if $d == null then "missing 0 0"
			elif $d.rolloutState == "FAILED" then "failed 0 0"
			elif $d.status != "PRIMARY" then "replaced 0 0"
			elif ($all | length) == 1 and $d.rolloutState == "COMPLETED" and $d.running == $d.desired then "completed 0 0"
			else "waiting \($d.running) \($d.desired)" end' "$workdir/deployments.json")
		read -r verdict running desired <<<"$rollout"
		# A deployment that was listed and is gone was replaced; one not listed yet is new.
		if [ "$verdict" = missing ] && $seen; then
			verdict=replaced
		fi
		case $verdict in
		completed) break ;;
		failed)
			echo "ECS reports: $(jq -r --arg id "$primary" '.[] | select(.id == $id) | .reason // "no reason"' "$workdir/deployments.json" | redact)" >&2
			aftermath="The circuit breaker returns the service to the previous release, which the job family still runs."
			fail "The rollout of $app_revision failed."
			;;
		replaced)
			aftermath="The job family still runs the previous release."
			fail "Another deployment replaced the rollout of $app_revision: the circuit breaker rolled it back, or something else changed the service."
			;;
		missing) echo "Waiting for the rollout to start." ;;
		waiting)
			seen=true
			echo "Waiting for the rollout: $running of $desired tasks running."
			;;
		esac
	else
		unread=$((unread + 1))
		if [ "$unread" -ge 5 ]; then
			fail "Could not read the service."
		fi
		echo "Could not read the service; trying again."
	fi
	checks=$((checks + 1))
	if [ "$checks" -ge 100 ]; then
		fail "The rollout of $app_revision did not complete within 25 minutes."
	fi
	pause 15
done
echo "The service runs $app_revision."
aftermath="The service runs $app_revision, but the job family or the release tags were not updated: run the deploy again."

# Only now: the weekly schedules and one-off commands run the latest job revision.
register_release "$job_template_family" "$job_family"
job_revision=$registered

for repository in "${repositories[@]}"; do
	tags=$(aws_call ecr describe-images --repository-name "$repository" --image-ids "imageTag=$sha" \
		--query 'imageDetails[0].imageTags[]' --output text) ||
		fail "Could not read the tags of $repository:$sha."
	if tr '\t' '\n' <<<"$tags" | grep -qxF "$release_tag"; then
		echo "$repository:$sha already carries $release_tag."
		continue
	fi
	# The stored manifest unchanged, so that the new tag names the same digest.
	aws_call ecr batch-get-image --repository-name "$repository" --image-ids "imageTag=$sha" \
		--accepted-media-types \
		application/vnd.oci.image.index.v1+json \
		application/vnd.oci.image.manifest.v1+json \
		application/vnd.docker.distribution.manifest.list.v2+json \
		application/vnd.docker.distribution.manifest.v2+json \
		--query 'images[0].{manifest: imageManifest, mediaType: imageManifestMediaType, digest: imageId.imageDigest}' \
		--output json >"$workdir/image.json" || fail "Could not read the manifest of $repository:$sha."
	jq -j '.manifest' "$workdir/image.json" >"$workdir/manifest.json"
	aws_call ecr put-image --repository-name "$repository" --image-tag "$release_tag" \
		--image-manifest "file://$workdir/manifest.json" \
		--image-manifest-media-type "$(jq -r '.mediaType' "$workdir/image.json")" \
		--image-digest "$(jq -r '.digest' "$workdir/image.json")" \
		--query 'image.imageId.imageTag' --output text >/dev/null ||
		fail "Could not tag $repository:$sha as $release_tag."
	echo "Tagged $repository:$sha as $release_tag."
done

aftermath="The release is deployed; only the check of the site did not finish."
if [ "$desired_count" -eq 0 ]; then
	echo "No task runs (desired count 0), so the site is not checked."
else
	site=$(jq -r '.containerDefinitions[] | select(.name == "backend") | (.environment // [])[]
		| select(.name == "ROLA_FRONTEND_URL") | .value' "$workdir/$app_family.json")
	if [ -z "$site" ]; then
		aftermath=""
		fail "Deployed, but $app_revision names no ROLA_FRONTEND_URL to check."
	fi
	# 12 attempts 10 seconds apart try for about 2 minutes.
	attempts=0
	while :; do
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$site/api/v1/contests" || true)
		if [ "$code" = 200 ]; then
			break
		fi
		attempts=$((attempts + 1))
		if [ "$attempts" -ge 12 ]; then
			aftermath=""
			fail "Deployed, but the site does not answer: HTTP $code."
		fi
		echo "The site answered HTTP $code; trying again."
		pause 10
	done
	echo "The site answers HTTP 200."
fi

echo "Deployed $sha to $env: $app_revision and $job_revision."
