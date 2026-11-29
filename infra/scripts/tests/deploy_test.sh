#!/usr/bin/env bash
# Tests infra/scripts/deploy.sh against the stand-ins in bin/ for aws, curl and sleep, so it
# needs only bash and jq: no AWS credentials, no network, and no real waits. Each test_
# function is a scenario; the arguments name the scenarios to run, and none runs them all.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script="$here/../deploy.sh"
fixtures="$here/fixtures"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

SHA=0123456789abcdef0123456789abcdef01234567
OTHER_SHA=89abcdef0123456789abcdef0123456789abcdef
TASK_ID=3f2a9c1e8b7d4e6fa0c5b1d2e3f4a5b6
TASK_ARN="arn:aws:ecs:eu-central-1:123456789012:task/rola-dev/$TASK_ID"
PRIMARY=ecs-svc/8513578813327530018
PREVIOUS=ecs-svc/4417920186390201553
REGISTRY=123456789012.dkr.ecr.eu-central-1.amazonaws.com
DIGEST=sha256:4c1e9f0a7b2d3e5f6a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f
MANIFEST='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b","size":1234,"platform":{"architecture":"arm64","os":"linux"}}]}'

# --- The scenario's state: what the stand-ins answer and what they recorded ---

# Answers every call of <key>, or with <key>.<n> only the nth.
respond() {
	printf '%s\n' "$2" >"$state/responses/$1"
}

# Makes the nth call of <key> fail, with <text> or the stand-in's access error.
fail_call() {
	printf '%s' "${3:-}" >"$state/fail/$1.$2"
}

# Makes the nth call of <key>, or of sleep, send <signal> to deploy.sh.
signal_call() {
	echo "$3" >"$state/signal/$1.$2"
}

# One entry of the deployments that the rollout checks read.
deployment() {
	jq -nc --arg id "$1" --arg status "$2" --arg rollout "$3" --argjson running "$4" \
		--argjson desired "$5" --arg reason "${6:-ECS deployment $1 in progress.}" \
		'{id: $id, status: $status, rolloutState: $rollout, reason: $reason, running: $running, desired: $desired}'
}

# A service whose migration and rollout succeed and whose site answers.
setup() {
	state="$tmp/$1"
	mkdir -p "$state/responses" "$state/fail" "$state/signal" "$state/templates"
	cp "$fixtures/app-template.json" "$state/templates/app.json"
	cp "$fixtures/job-template.json" "$state/templates/job.json"
	: >"$state/calls.log"
	: >"$state/registered.log"
	: >"$state/put-image.log"
	: >"$state/task-file.log"
	: >"$state/summary.md"
	task_file="$state/migration-task"
	respond ecr-describe-images-digest "$DIGEST"
	respond ecr-describe-images-tags "$SHA"
	respond ecs-describe-services '{"status": "ACTIVE", "loadBalancers": 1, "desiredCount": 1, "network": {"awsvpcConfiguration": {"subnets": ["subnet-0a1b2c3d4e5f6a7b8"], "securityGroups": ["sg-0a1b2c3d4e5f6a7b8"], "assignPublicIp": "DISABLED"}}}'
	respond ecs-run-task "{\"task\": \"$TASK_ARN\", \"failure\": null}"
	respond ecs-describe-tasks.1 '{"status": "PROVISIONING", "exitCode": null, "stopCode": null, "reason": null}'
	respond ecs-describe-tasks '{"status": "STOPPED", "exitCode": 0, "stopCode": "EssentialContainerExited", "reason": "Essential container in task exited"}'
	respond ecs-stop-task STOPPED
	respond ecs-update-service "$PRIMARY"
	respond ecs-describe-services-deployments.1 "[$(deployment "$PRIMARY" PRIMARY IN_PROGRESS 0 1), $(deployment "$PREVIOUS" ACTIVE COMPLETED 1 1)]"
	respond ecs-describe-services-deployments "[$(deployment "$PRIMARY" PRIMARY COMPLETED 1 1 "ECS deployment $PRIMARY completed.")]"
	respond ecr-batch-get-image "$(jq -nc --arg manifest "$MANIFEST" --arg digest "$DIGEST" \
		'{manifest: $manifest, mediaType: "application/vnd.oci.image.index.v1+json", digest: $digest}')"
	respond ecr-put-image "release-dev-$SHA"
	echo 200 >"$state/http-code"
}

# Runs deploy.sh with the arguments and checks that its output and step summary leak no
# account ID or ARN, as every scenario must.
run_deploy() {
	PATH="$here/bin:$PATH" DEPLOY_TEST_STATE="$state" GITHUB_STEP_SUMMARY="$state/summary.md" \
		MIGRATION_TASK_FILE="$task_file" "$script" "$@" </dev/null >"$state/output" 2>&1
	status=$?
	if grep -Eq '[0-9]{12}|arn:aws' "$state/output" "$state/summary.md"; then
		flunk "the output or the step summary shows an account ID or an ARN"
	fi
}

# --- Assertions ---

flunk() {
	echo "    FAIL: $1"
	failures=$((failures + 1))
}

expect_status() {
	[ "$status" -eq "$1" ] || flunk "exit code $status, expected $1"
}

expect_output() {
	grep -qF -- "$1" "$state/output" || flunk "no output line contains: $1"
}

expect_no_output() {
	! grep -qF -- "$1" "$state/output" || flunk "an output line contains: $1"
}

expect_summary() {
	[ "$(cat "$state/summary.md")" = "$1" ] || flunk "step summary is: $(cat "$state/summary.md")"
}

# The number of calls of <key>, as the aws stand-in names them, or of curl.
expect_calls() {
	local count
	count=$(grep -c "^$1 " "$state/calls.log")
	[ "$count" -eq "$2" ] || flunk "$count calls of $1, expected $2"
}

expect_call_with() {
	grep -q "^$1 .*$2" "$state/calls.log" || flunk "no call of $1 with: $2"
}

expect_registered() {
	[ "$(tr '\n' ' ' <"$state/registered.log")" = "$1 " ] ||
		flunk "registered: $(tr '\n' ' ' <"$state/registered.log"), expected $1"
}

expect_json() {
	[ "$(jq -S . "$1")" = "$(jq -S . <<<"$2")" ] || flunk "$1 differs from the expected JSON"
}

expect_no_task_file() {
	[ ! -e "$state/migration-task" ] || flunk "MIGRATION_TASK_FILE was left behind"
}

# --- Scenarios ---

test_deploys_with_one_task() {
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "Both images of $SHA are published."
	expect_output "Running migrations in task $TASK_ID."
	expect_output "Rolling out rola-dev-app:1."
	expect_output "Tagged rola-backend:$SHA as release-dev-$SHA."
	expect_output "Tagged rola-frontend:$SHA as release-dev-$SHA."
	expect_output "The site answers HTTP 200."
	expect_output "Deployed $SHA to dev: rola-dev-app:1 and rola-dev-job:1."
	expect_summary "Deployed \`$SHA\` to dev."
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
	expect_calls ecr-describe-images-digest 2
	expect_call_with ecr-describe-images-digest "--repository-name rola-backend --image-ids imageTag=$SHA"
	expect_call_with ecr-describe-images-digest "--repository-name rola-frontend --image-ids imageTag=$SHA"
	expect_call_with ecs-describe-task-definition "--task-definition rola-dev-job-template"
	expect_call_with ecs-describe-task-definition "--task-definition rola-dev-app-template"
	expect_call_with ecs-run-task "--cluster rola-dev --task-definition rola-dev-migrate:1"
	expect_json "$state/run-task-network.json" '{"awsvpcConfiguration": {"subnets": ["subnet-0a1b2c3d4e5f6a7b8"], "securityGroups": ["sg-0a1b2c3d4e5f6a7b8"], "assignPublicIp": "DISABLED"}}'
	expect_json "$state/run-task-overrides.json" '{"containerOverrides": [{"name": "job", "command": ["sh", "-c", "python manage.py migrate --noinput && python manage.py createcachetable"]}]}'
	expect_calls ecs-describe-tasks 2
	[ "$(sort -u "$state/task-file.log")" = "$TASK_ARN" ] ||
		flunk "MIGRATION_TASK_FILE did not hold the task's ARN while it ran"
	expect_no_task_file
	expect_calls ecs-stop-task 0
	expect_calls ecs-update-service 1
	expect_call_with ecs-update-service "--cluster rola-dev --service rola-dev-app --task-definition rola-dev-app:1"
	expect_calls ecs-describe-services-deployments 2
	expect_calls ecr-batch-get-image 2
	[ "$(cat "$state/put-image.log")" = "rola-backend release-dev-$SHA $DIGEST application/vnd.oci.image.index.v1+json $MANIFEST
rola-frontend release-dev-$SHA $DIGEST application/vnd.oci.image.index.v1+json $MANIFEST" ] ||
		flunk "PutImage did not get the stored manifest, its media type and digest"
	expect_calls curl 1
	expect_call_with curl "https://dev.rola.example/api/v1/contests"
}

test_deploys_to_production() {
	respond ecr-put-image "release-production-$SHA"
	run_deploy production "$SHA"
	expect_status 0
	expect_registered "rola-production-migrate rola-production-app rola-production-job"
	expect_call_with ecs-describe-services "--cluster rola-production --services rola-production-app"
	expect_call_with ecs-describe-task-definition "--task-definition rola-production-job-template"
	expect_call_with ecs-update-service "--cluster rola-production --service rola-production-app --task-definition rola-production-app:1"
	expect_call_with ecr-put-image "--image-tag release-production-$SHA"
	expect_summary "Deployed \`$SHA\` to production."
}

test_registers_the_templates_with_the_release_images() {
	run_deploy dev "$SHA"
	expect_status 0
	# The fixtures as describe-task-definition prints them; only these changes may reach
	# register-task-definition.
	local readonly_fields='del(.taskDefinitionArn, .revision, .status, .requiresAttributes, .compatibilities, .registeredAt, .registeredBy)'
	expect_json "$state/registered/rola-dev-app.json" "$(jq --arg backend "$REGISTRY/rola-backend:$SHA" \
		--arg frontend "$REGISTRY/rola-frontend:$SHA" ".taskDefinition | $readonly_fields
		| .family = \"rola-dev-app\"
		| .containerDefinitions[0].image = \$backend
		| .containerDefinitions[1].image = \$backend
		| .containerDefinitions[2].image = \$frontend" "$fixtures/app-template.json")"
	local job
	job=$(jq --arg backend "$REGISTRY/rola-backend:$SHA" ".taskDefinition | $readonly_fields
		| .containerDefinitions[0].image = \$backend" "$fixtures/job-template.json")
	expect_json "$state/registered/rola-dev-migrate.json" "$(jq '.family = "rola-dev-migrate"' <<<"$job")"
	expect_json "$state/registered/rola-dev-job.json" "$(jq '.family = "rola-dev-job"' <<<"$job")"
}

test_skips_the_site_check_with_desired_count_0() {
	respond ecs-describe-services '{"status": "ACTIVE", "loadBalancers": 1, "desiredCount": 0, "network": {"awsvpcConfiguration": {"subnets": ["subnet-0a1b2c3d4e5f6a7b8"], "securityGroups": ["sg-0a1b2c3d4e5f6a7b8"], "assignPublicIp": "DISABLED"}}}'
	respond ecs-describe-services-deployments.1 "[$(deployment "$PRIMARY" PRIMARY IN_PROGRESS 0 0), $(deployment "$PREVIOUS" ACTIVE COMPLETED 0 0)]"
	respond ecs-describe-services-deployments "[$(deployment "$PRIMARY" PRIMARY COMPLETED 0 0)]"
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "No task runs (desired count 0), so the site is not checked."
	expect_calls curl 0
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

test_refuses_bad_arguments() {
	local args
	for args in "" "dev" "staging $SHA" "dev ${SHA:0:39}" "dev ${SHA}0" "dev 0123456789ABCDEF0123456789ABCDEF01234567" "dev $SHA extra"; do
		: >"$state/summary.md"
		# shellcheck disable=SC2086 # The words are the arguments.
		run_deploy $args
		[ "$status" -eq 2 ] || flunk "exit code $status for arguments '$args', expected 2"
		grep -qF "usage: " "$state/output" || flunk "no usage for arguments '$args'"
		[ "$(cat "$state/summary.md")" = "The deploy was refused: wrong arguments." ] ||
			flunk "step summary for arguments '$args' is: $(cat "$state/summary.md")"
	done
	[ ! -s "$state/calls.log" ] || flunk "bad arguments reached AWS"
}

test_refuses_an_unpublished_image() {
	fail_call ecr-describe-images-digest 2 "
An error occurred (ImageNotFoundException) when calling the DescribeImages operation: The image with imageId {imageDigest:'null', imageTag:'$SHA'} does not exist within the repository with name 'rola-frontend' in the registry with id '123456789012'"
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "rola-frontend:$SHA is not published."
	expect_output "in the registry with id '<redacted>'"
	expect_summary "The deploy of \`$SHA\` to dev failed: rola-frontend:$SHA is not published."
	expect_calls ecs-describe-services 0
	expect_calls ecs-register-task-definition 0
}

test_refuses_when_the_image_lookup_fails() {
	fail_call ecr-describe-images-digest 1
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "Could not look up rola-backend:$SHA."
	expect_no_output "is not published"
	expect_calls ecr-describe-images-digest 1
	expect_calls ecs-register-task-definition 0
}

test_prints_aws_errors_redacted() {
	fail_call ecr-describe-images-digest 1
	run_deploy dev "$SHA"
	expect_output "AWS CLI: An error occurred (AccessDeniedException) when calling the DescribeImages operation: User: <arn> is not authorized to perform: ecr:DescribeImages on resource: <arn> because no identity-based policy allows the ecr:DescribeImages action"
	! grep -qx 'AWS CLI: *' "$state/output" || flunk "the AWS error's blank line was printed"
}

test_refuses_a_switched_off_stack() {
	respond ecs-describe-services '{"status": "ACTIVE", "loadBalancers": 0, "desiredCount": 0, "network": {"awsvpcConfiguration": {"subnets": ["subnet-0a1b2c3d4e5f6a7b8"], "securityGroups": ["sg-0a1b2c3d4e5f6a7b8"], "assignPublicIp": "DISABLED"}}}'
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "The dev stack is switched off: its database is stopped. Switch it on first."
	expect_calls ecs-register-task-definition 0
	expect_calls ecs-run-task 0
}

test_refuses_an_inactive_service() {
	respond ecs-describe-services null
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "The service rola-dev-app is not active."
	expect_calls ecs-register-task-definition 0
}

# Valid JSON with a stray brace after it: jq reads the fields that the checks compare, then
# fails, and the desired count, read without a guard, stops the script.
test_refuses_at_an_unexpected_error_before_any_change() {
	respond ecs-describe-services '{"status": "ACTIVE", "loadBalancers": 1, "desiredCount": 1, "network": {"awsvpcConfiguration": {"subnets": ["subnet-0a1b2c3d4e5f6a7b8"], "securityGroups": ["sg-0a1b2c3d4e5f6a7b8"], "assignPublicIp": "DISABLED"}}} }'
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "The deploy stopped at an unexpected error."
	expect_summary "The deploy of \`$SHA\` to dev failed: The deploy stopped at an unexpected error."
	expect_calls ecs-register-task-definition 0
	expect_calls ecs-run-task 0
}

test_refuses_a_template_image_without_a_tag() {
	jq '.taskDefinition.containerDefinitions[0].image |= sub(":unreleased$"; "")' \
		"$fixtures/job-template.json" >"$state/templates/job.json"
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "container job has an image without a tag"
	expect_output "Could not render rola-dev-migrate from rola-dev-job-template."
	expect_calls ecs-register-task-definition 0
}

test_fails_when_run_task_reports_a_failure() {
	respond ecs-run-task '{"task": null, "failure": "RESOURCE:ENI"}'
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "ECS did not start the migration task: RESOURCE:ENI."
	expect_output "Could not start the migration task. The service and the job family still run the previous release."
	expect_registered "rola-dev-migrate"
	expect_calls ecs-describe-tasks 0
	expect_calls ecs-stop-task 0
	expect_calls ecs-update-service 0
}

test_prints_a_run_task_failure_redacted() {
	respond ecs-run-task '{"task": null, "failure": "ECS was unable to assume the role arn:aws:iam::123456789012:role/rola-dev-task-execution of account 123456789012"}'
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "ECS did not start the migration task: ECS was unable to assume the role <arn> of account <redacted>."
	expect_output "Could not start the migration task. The service and the job family still run the previous release."
}

# The started migration task is stopped when the script stops at an error of its own.
test_fails_at_an_unexpected_error_after_the_first_registration() {
	task_file="$state/no-such-directory/migration-task"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The deploy stopped at an unexpected error. The service and the job family still run the previous release."
	expect_summary "The deploy of \`$SHA\` to dev failed: The deploy stopped at an unexpected error. The service and the job family still run the previous release."
	expect_registered "rola-dev-migrate"
	expect_calls ecs-describe-tasks 0
	expect_calls ecs-stop-task 1
	expect_calls ecs-update-service 0
}

test_fails_when_the_migrations_fail() {
	respond ecs-describe-tasks '{"status": "STOPPED", "exitCode": 1, "stopCode": "EssentialContainerExited", "reason": "Essential container in task exited"}'
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Migration task $TASK_ID ended with exit code 1: EssentialContainerExited, Essential container in task exited."
	expect_output "  aws logs tail /rola/dev/app --since 1d --log-stream-name-prefix job/job/$TASK_ID"
	expect_output "The migrations failed. The service and the job family still run the previous release."
	expect_summary "The deploy of \`$SHA\` to dev failed: The migrations failed. The service and the job family still run the previous release."
	expect_registered "rola-dev-migrate"
	expect_calls ecs-stop-task 0
	expect_calls ecs-update-service 0
	expect_calls ecr-put-image 0
	expect_no_task_file
}

test_fails_when_the_migration_container_has_no_exit_code() {
	respond ecs-describe-tasks "{\"status\": \"STOPPED\", \"exitCode\": null, \"stopCode\": \"TaskFailedToStart\", \"reason\": \"CannotPullContainerError: pull image manifest has been retried 7 time(s): failed to resolve ref $REGISTRY/rola-backend:$SHA: not found\"}"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Migration task $TASK_ID ended with exit code none: TaskFailedToStart, CannotPullContainerError"
	expect_output "<redacted>.dkr.ecr.eu-central-1.amazonaws.com"
	expect_output "The migrations failed."
	expect_calls ecs-update-service 0
}

test_stops_a_migration_that_never_finishes() {
	respond ecs-describe-tasks '{"status": "RUNNING", "exitCode": null, "stopCode": null, "reason": null}'
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Migration task $TASK_ID did not finish within 15 minutes. The service and the job family still run the previous release."
	expect_output "Stopping migration task $TASK_ID."
	expect_calls ecs-describe-tasks 90
	expect_calls ecs-stop-task 1
	expect_call_with ecs-stop-task "--cluster rola-dev --task $TASK_ARN"
	expect_calls ecs-update-service 0
	expect_no_task_file
}

# The file is the hand-off to the workflow's last step, which stops the task when this
# script could not.
test_keeps_the_task_file_when_the_migration_cannot_be_stopped() {
	respond ecs-describe-tasks '{"status": "RUNNING", "exitCode": null, "stopCode": null, "reason": null}'
	fail_call ecs-stop-task 1
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Migration task $TASK_ID did not finish within 15 minutes. The service and the job family still run the previous release."
	expect_output "AWS CLI: An error occurred (AccessDeniedException) when calling the StopTask operation"
	expect_output "Could not stop migration task $TASK_ID; stop it by hand."
	expect_calls ecs-stop-task 1
	[ "$(cat "$state/migration-task" 2>/dev/null)" = "$TASK_ARN" ] ||
		flunk "MIGRATION_TASK_FILE does not hold the task's ARN"
}

test_tolerates_an_unreadable_migration_check() {
	fail_call ecs-describe-tasks 1
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "AWS CLI: An error occurred (AccessDeniedException) when calling the DescribeTasks operation"
	expect_output "Could not read migration task $TASK_ID; trying again."
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

test_tolerates_four_unreadable_migration_checks_in_a_row() {
	local n
	for n in 1 2 3 4; do fail_call ecs-describe-tasks "$n"; done
	run_deploy dev "$SHA"
	expect_status 0
	expect_calls ecs-describe-tasks 5
	expect_calls ecs-stop-task 0
}

test_stops_after_five_unreadable_migration_checks_in_a_row() {
	local n
	for n in 1 2 3 4 5; do fail_call ecs-describe-tasks "$n"; done
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Could not read migration task $TASK_ID. The service and the job family still run the previous release."
	expect_calls ecs-describe-tasks 5
	expect_calls ecs-stop-task 1
	expect_calls ecs-update-service 0
	expect_no_task_file
}

test_counts_only_unreadable_migration_checks_in_a_row() {
	local n
	respond ecs-describe-tasks.6 '{"status": "RUNNING", "exitCode": null, "stopCode": null, "reason": null}'
	for n in 2 3 4 5 7 8 9 10; do fail_call ecs-describe-tasks "$n"; done
	run_deploy dev "$SHA"
	expect_status 0
	expect_calls ecs-describe-tasks 11
}

test_fails_a_failed_rollout() {
	respond ecs-describe-services-deployments.2 "[$(deployment "$PRIMARY" PRIMARY FAILED 0 1 "ECS deployment circuit breaker: tasks failed to start. Task $TASK_ARN stopped."), $(deployment "$PREVIOUS" ACTIVE COMPLETED 1 1)]"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "ECS reports: ECS deployment circuit breaker: tasks failed to start. Task <arn> stopped."
	expect_output "The rollout of rola-dev-app:1 failed. The circuit breaker returns the service to the previous release, which the job family still runs."
	expect_registered "rola-dev-migrate rola-dev-app"
	expect_calls ecr-put-image 0
	expect_calls curl 0
}

# What ECS lists once the circuit breaker started the rollback: ours is no longer primary.
test_fails_a_rollout_that_the_circuit_breaker_rolls_back() {
	respond ecs-describe-services-deployments.2 "[$(deployment ecs-svc/2290417753118804466 PRIMARY IN_PROGRESS 0 1), $(deployment "$PRIMARY" ACTIVE FAILED 0 1 "ECS deployment circuit breaker: tasks failed to start.")]"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "ECS reports: ECS deployment circuit breaker: tasks failed to start."
	expect_output "The rollout of rola-dev-app:1 failed. The circuit breaker returns the service to the previous release, which the job family still runs."
	expect_no_output "Another deployment replaced"
	expect_calls ecs-describe-services-deployments 2
	expect_registered "rola-dev-migrate rola-dev-app"
}

test_waits_for_the_deployment_to_be_listed() {
	respond ecs-describe-services-deployments.1 "[$(deployment "$PREVIOUS" PRIMARY COMPLETED 1 1)]"
	respond ecs-describe-services-deployments.2 "[$(deployment "$PRIMARY" PRIMARY IN_PROGRESS 0 1), $(deployment "$PREVIOUS" ACTIVE COMPLETED 1 1)]"
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "Waiting for the rollout to start."
	expect_output "Waiting for the rollout: 0 of 1 tasks running."
	expect_calls ecs-describe-services-deployments 3
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

test_waits_until_the_previous_deployment_is_drained() {
	respond ecs-describe-services-deployments.2 "[$(deployment "$PRIMARY" PRIMARY COMPLETED 1 1), $(deployment "$PREVIOUS" ACTIVE COMPLETED 1 1)]"
	respond ecs-describe-services-deployments.3 "[$(deployment "$PRIMARY" PRIMARY IN_PROGRESS 0 1)]"
	run_deploy dev "$SHA"
	expect_status 0
	expect_calls ecs-describe-services-deployments 4
}

test_waits_for_the_tasks_of_a_completed_deployment() {
	respond ecs-describe-services-deployments.2 "[$(deployment "$PRIMARY" PRIMARY COMPLETED 1 2)]"
	respond ecs-describe-services-deployments "[$(deployment "$PRIMARY" PRIMARY COMPLETED 2 2)]"
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "Waiting for the rollout: 1 of 2 tasks running."
	expect_calls ecs-describe-services-deployments 3
}

test_fails_a_rollout_that_is_no_longer_primary() {
	respond ecs-describe-services-deployments.2 "[$(deployment ecs-svc/2290417753118804466 PRIMARY IN_PROGRESS 0 1), $(deployment "$PRIMARY" ACTIVE IN_PROGRESS 0 1)]"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Another deployment replaced the rollout of rola-dev-app:1: the circuit breaker rolled it back, or something else changed the service. The job family still runs the previous release."
	expect_calls ecs-describe-services-deployments 2
	expect_registered "rola-dev-migrate rola-dev-app"
}

test_fails_a_rollout_that_is_gone() {
	respond ecs-describe-services-deployments.2 "[$(deployment "$PREVIOUS" PRIMARY COMPLETED 1 1)]"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Another deployment replaced the rollout of rola-dev-app:1"
	expect_calls ecs-describe-services-deployments 2
	expect_registered "rola-dev-migrate rola-dev-app"
}

test_gives_up_on_a_rollout_that_never_completes() {
	respond ecs-describe-services-deployments "[$(deployment "$PRIMARY" PRIMARY IN_PROGRESS 0 1), $(deployment "$PREVIOUS" ACTIVE COMPLETED 1 1)]"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The rollout of rola-dev-app:1 did not complete within 25 minutes. ECS may still complete the rollout. The job family still runs the previous release, and the images may carry no release tag: run the deploy again."
	expect_calls ecs-describe-services-deployments 100
	expect_registered "rola-dev-migrate rola-dev-app"
}

test_tolerates_an_unreadable_rollout_check() {
	fail_call ecs-describe-services-deployments 2
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "Could not read the service; trying again."
	expect_calls ecs-describe-services-deployments 3
}

test_fails_after_five_unreadable_rollout_checks_in_a_row() {
	local n
	for n in 1 2 3 4 5; do fail_call ecs-describe-services-deployments "$n"; done
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Could not read the service. ECS may still complete the rollout."
	expect_calls ecs-describe-services-deployments 5
	expect_registered "rola-dev-migrate rola-dev-app"
}

test_counts_only_unreadable_rollout_checks_in_a_row() {
	local n
	respond ecs-describe-services-deployments.5 "[$(deployment "$PRIMARY" PRIMARY IN_PROGRESS 0 1), $(deployment "$PREVIOUS" ACTIVE COMPLETED 1 1)]"
	for n in 1 2 3 4 6 7 8 9; do fail_call ecs-describe-services-deployments "$n"; done
	run_deploy dev "$SHA"
	expect_status 0
	expect_calls ecs-describe-services-deployments 10
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

test_fails_when_the_service_update_fails() {
	fail_call ecs-update-service 1
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Could not update the service. The database is migrated; the service and the job family still run the previous release."
	expect_calls ecs-describe-services-deployments 0
}

test_fails_when_the_service_update_names_no_primary_deployment() {
	respond ecs-update-service None
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The service has no primary deployment of rola-dev-app:1. ECS may still complete the rollout. The job family still runs the previous release, and the images may carry no release tag: run the deploy again."
	expect_calls ecs-describe-services-deployments 0
	expect_registered "rola-dev-migrate rola-dev-app"
}

test_fails_when_the_job_family_cannot_be_registered() {
	fail_call ecs-register-task-definition 3
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The service runs rola-dev-app:1."
	expect_output "Could not register rola-dev-job. The service runs rola-dev-app:1, but the job family or the release tags were not updated: run the deploy again."
	expect_calls ecr-put-image 0
	expect_calls curl 0
}

test_fails_when_an_image_cannot_be_tagged() {
	fail_call ecr-put-image 1
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Could not tag rola-backend:$SHA as release-dev-$SHA. The service runs rola-dev-app:1, but the job family or the release tags were not updated: run the deploy again."
	expect_calls ecr-put-image 1
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

# The manifest is read from BatchGetImage's answer without a guard.
test_fails_at_an_unexpected_error_after_the_rollout() {
	respond ecr-batch-get-image "not JSON"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The deploy stopped at an unexpected error. The service runs rola-dev-app:1, but the job family or the release tags were not updated: run the deploy again."
	expect_summary "The deploy of \`$SHA\` to dev failed: The deploy stopped at an unexpected error. The service runs rola-dev-app:1, but the job family or the release tags were not updated: run the deploy again."
	expect_calls ecr-put-image 0
	expect_calls curl 0
}

test_keeps_a_release_tag_already_present() {
	respond ecr-describe-images-tags "$(printf '%s\t%s\t%s' "release-production-$OTHER_SHA" "$SHA" "release-dev-$SHA")"
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "rola-backend:$SHA already carries release-dev-$SHA."
	expect_output "rola-frontend:$SHA already carries release-dev-$SHA."
	expect_calls ecr-batch-get-image 0
	expect_calls ecr-put-image 0
}

test_tags_an_image_with_only_another_release_tag() {
	respond ecr-describe-images-tags "$(printf '%s\t%s' "$SHA" "release-dev-$SHA-old")"
	run_deploy dev "$SHA"
	expect_status 0
	expect_calls ecr-put-image 2
}

test_retries_the_site() {
	echo 502 >"$state/http-code.1"
	echo 000 >"$state/http-code.2"
	run_deploy dev "$SHA"
	expect_status 0
	expect_output "The site answered HTTP 502; trying again."
	expect_calls curl 3
}

test_fails_when_the_site_does_not_answer() {
	echo 503 >"$state/http-code"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Deployed, but the site does not answer: HTTP 503."
	expect_summary "The deploy of \`$SHA\` to dev failed: Deployed, but the site does not answer: HTTP 503."
	expect_calls curl 12
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

test_reports_a_release_without_a_site_to_check() {
	jq '(.taskDefinition.containerDefinitions[] | select(.name == "backend")) |= del(.environment)' \
		"$fixtures/app-template.json" >"$state/templates/app.json"
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "Deployed, but rola-dev-app:1 names no ROLA_FRONTEND_URL to check."
	expect_summary "The deploy of \`$SHA\` to dev failed: Deployed, but rola-dev-app:1 names no ROLA_FRONTEND_URL to check."
	expect_calls curl 0
	expect_registered "rola-dev-migrate rola-dev-app rola-dev-job"
}

# The first retry's wait is the third sleep: one each for the migration and the rollout.
test_fails_on_an_interrupt_during_the_site_check() {
	echo 502 >"$state/http-code.1"
	signal_call sleep 3 TERM
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The site answered HTTP 502; trying again."
	expect_output "The deploy was interrupted. The release is deployed; only the check of the site did not finish."
	expect_summary "The deploy of \`$SHA\` to dev failed: The deploy was interrupted. The release is deployed; only the check of the site did not finish."
	expect_calls curl 1
	expect_calls ecr-put-image 2
}

test_stops_the_migration_on_sigterm() {
	signal_call ecs-describe-tasks 1 TERM
	run_deploy dev "$SHA"
	expect_status 1
	expect_output "The deploy was interrupted. The service and the job family still run the previous release."
	expect_calls ecs-stop-task 1
	expect_calls ecs-update-service 0
	expect_no_task_file
}

# A second signal while the cleanup stops the migration task must not cut it short.
test_finishes_the_cleanup_on_a_second_signal() {
	signal_call ecs-describe-tasks 1 TERM
	signal_call ecs-stop-task 1 TERM
	run_deploy dev "$SHA"
	expect_status 1
	expect_summary "The deploy of \`$SHA\` to dev failed: The deploy was interrupted. The service and the job family still run the previous release."
	expect_calls ecs-stop-task 1
	expect_no_task_file
}

# HUP rather than INT: a shell that starts the suite in the background ignores SIGINT, and
# bash cannot trap a signal that it inherited ignored.
test_refuses_on_sighup_before_any_change() {
	signal_call ecr-describe-images-digest 1 HUP
	run_deploy dev "$SHA"
	expect_status 2
	expect_output "The deploy was interrupted."
	expect_summary "The deploy of \`$SHA\` to dev failed: The deploy was interrupted."
	expect_calls ecs-register-task-definition 0
	expect_calls ecs-stop-task 0
}

# --- Runner ---

if [ "$#" -gt 0 ]; then
	scenarios=("$@")
else
	# In the order of this file.
	read -r -a scenarios <<<"$(sed -n 's/^\(test_[a-z0-9_]*\)() {$/\1/p' "$0" | tr '\n' ' ')"
fi

passed=0
failed=0
for scenario in "${scenarios[@]}"; do
	if (
		failures=0
		setup "$scenario"
		"$scenario"
		if [ "$failures" -gt 0 ]; then
			sed 's/^/      | /' "$state/output"
		fi
		exit "$failures"
	); then
		passed=$((passed + 1))
		echo "ok   $scenario"
	else
		failed=$((failed + 1))
		echo "FAIL $scenario"
	fi
done
echo "$passed passed, $failed failed in ${SECONDS}s."
[ "$failed" -eq 0 ]
