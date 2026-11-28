==============
AWS deployment
==============

``infra/`` describes Rola's two AWS stacks, dev and production, in OpenTofu.
Each stack has its own VPC. In each, CloudFront passes requests to an
Application Load Balancer and a Fargate task, which uses RDS PostgreSQL, S3
and SES. This
page is for the operator who applies the configuration: what it creates, the
order of the first apply, switching dev on and off, the secrets and their
rotation, logs, one-off commands, alarms and teardown. :doc:`deployment`
describes the Compose deployment on one server.

Everything is applied by hand from a laptop. CI only checks the formatting
and validates the roots (see :doc:`contributing`), with no AWS credentials.

.. warning::

   No workflow publishes the images or deploys a release yet; see
   `Missing pieces`_. Until one does, a stack serves the application only
   after a release is pushed and registered by hand.

What the configuration creates
==============================

Four roots, each with its own state in the bucket
``rola-si-opentofu-state``, and one module that both environment roots use:

.. list-table::
   :header-rows: 1
   :widths: 22 22 56

   * - Root
     - State key
     - Holds
   * - ``infra/bootstrap``
     - ``bootstrap/terraform.tfstate``
     - The state bucket: versioned, private, encrypted, TLS only, noncurrent
       versions kept for 90 days.
   * - ``infra/account``
     - ``account/terraform.tfstate``
     - What exists once per account: the image repositories, GitHub's OIDC
       provider and the publish role, the account settings, SES, the account
       alerts and the budget.
   * - ``infra/envs/dev``
     - ``envs/dev/terraform.tfstate``
     - The zone ``dev.rola.si`` and its CAA record, and the dev stack.
   * - ``infra/envs/production``
     - ``envs/production/terraform.tfstate``
     - The zone ``staging.rola.si`` and its CAA record, and the production
       stack. The site stays on ``staging.rola.si`` until the launch.

``infra/modules/stack`` is the stack. The environment roots differ only in
the arguments they pass to it in their ``main.tf``.

The account root
----------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Resource
     - Settings
   * - ECR repositories ``rola-backend`` and ``rola-frontend``
     - Immutable tags, a scan on every push, the newest 60 tagged images
       kept.
   * - Role ``rola-github-publish``
     - Assumed by the GitHub workflow on the ``main`` branch through the OIDC
       provider ``token.actions.githubusercontent.com``; pushes to the two
       repositories only.
   * - Account settings
     - S3 Block Public Access for the whole account, EBS encryption by
       default in ``eu-central-1``, and the ECS service-linked role.
   * - SES identity ``rola.si``
     - Imported. Its MAIL FROM domain is ``mail.rola.si``. The DKIM and MAIL
       FROM records are in the ``rola.si`` zone at Cloudflare.
   * - Topic ``rola-alerts``
     - Imported, with its confirmed email subscription. The SES alarms
       ``rola-ses-bounce-rate`` and ``rola-ses-complaint-rate``, also
       imported, notify it.
   * - Budget ``rola-monthly``
     - Imported. ``budget_limit_usd`` sets its limit, 90 USD by default, the
       limit of the hand-made budget; it mails at 80 and 100 % of the actual
       cost and at 100 % of the forecast. Both stacks together are expected
       to cost about that much, so set ``budget_limit_usd`` in
       ``infra/account/terraform.tfvars`` once production runs, or the
       notifications arrive every month.
   * - Anomaly monitor ``rola-services``
     - Imported, with the subscription ``rola-daily-anomalies``, which mails
       once a day about anomalies of 10 USD or more.

The imported resources were made by hand. ``infra/account/imports.tf``
brings them into the state on the first apply, except the email
subscription: its ARN lets anyone unsubscribe the address without
credentials, so it is in no tracked file.

One stack
---------

A request takes this path:

.. code-block:: text

   viewer --HTTPS--> CloudFront: distribution, web ACL, Free plan
          --HTTPS with X-Origin-Verify--> origin.<zone>: load balancer, port 443
          --HTTP--> task: frontend container (nginx), port 8080
          --HTTP--> backend container (Gunicorn), 127.0.0.1:8000

   backend --PostgreSQL over TLS--> RDS, in the data subnets
           --S3 gateway endpoint--> media and export buckets
           --SMTP, port 465--> SES

``<env>`` is ``dev`` or ``production`` in every name below.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Part
     - Resources
   * - Network
     - VPC ``rola-<env>``: ``10.20.0.0/16`` for dev, ``10.10.0.0/16`` for
       production. Two public subnets hold the load balancer and the tasks,
       which get public addresses because there is no NAT gateway. Two data
       subnets with no route to the internet hold the database. The load
       balancer accepts 443 from CloudFront's addresses only, the tasks
       accept 8080 from the load balancer only, and the database accepts
       5432 from the tasks only.
   * - Load balancer
     - ``rola-<env>``, only while the stack runs. It forwards a request to
       the target group ``rola-<env>-frontend`` only if its
       ``X-Origin-Verify`` header carries the origin secret, and answers
       every other request with 403.
   * - ECS
     - Cluster ``rola-<env>`` and service ``rola-<env>-app``, on Fargate
       (arm64): 1 vCPU and 2 GiB in production, 0.5 vCPU and 1 GiB in dev.
       A task runs three containers. ``static`` runs ``collectstatic`` into
       a task volume and exits. ``backend`` runs Gunicorn, and ``frontend``
       runs nginx, which serves the static files and passes the API to
       Gunicorn.
   * - Task definitions
     - OpenTofu keeps the configuration in the families
       ``rola-<env>-app-template`` and ``rola-<env>-job-template``, with the
       placeholder image tag ``unreleased``. The deploy workflow copies them
       with real image tags into ``rola-<env>-app`` and ``rola-<env>-job``,
       so the latest revision of those two is always a release. OpenTofu
       sets the service's task definition only when it creates the service.
       An apply that changes the containers' settings or sizes therefore
       only changes the templates: run the deploy workflow afterwards to
       bring the change to the service and to the job family.
       ``--force-new-deployment`` alone restarts the old configuration.
       Change ``mail_from_address`` and deploy in one go: the SMTP user may
       send only from the new address as soon as the apply ends.
       The job family's one container, ``job``, runs migrations, the weekly
       commands and one-off management commands.
   * - Roles
     - ``rola-<env>-task-execution`` starts tasks, ``rola-<env>-task`` is
       what the containers run as, ``rola-<env>-scheduler`` runs the
       schedules, and ``rola-<env>-deploy`` is assumed by the GitHub deploy
       workflow from the GitHub environment ``<env>`` only. The deploy role
       can register only its own stack's families and pass only its own
       stack's roles. It can still place a task of its own stack in any
       subnet and security group of the account, because ECS has no
       condition key for them on ``RunTask``; only the other stack's
       secrets, which it cannot read, protect that stack's database. Full
       separation needs one account per environment.
   * - Database
     - RDS ``rola-<env>``: PostgreSQL 18 on ``db.t4g.micro``, 20 GiB of gp3
       that grows to 50 GiB, encrypted, TLS only. Point-in-time recovery
       for 14 days, 1 day in dev. Production has deletion protection and
       keeps a final snapshot on deletion. Backups run at 01:00 UTC and
       maintenance on Tuesdays at 02:00 UTC. In production a change to the
       instance other than its password waits for that maintenance window;
       dev applies changes at once.
   * - Storage
     - Private buckets ``rola-<env>-media-<suffix>`` for the photographs and
       ``rola-<env>-export-<suffix>`` for contest exports, which are deleted
       after 7 days. The task role reads, writes and deletes in the media
       bucket and may only upload to the export bucket.
   * - Mail
     - IAM user ``rola-<env>-smtp``, whose SMTP credentials may send only
       from ``no-reply@rola.si`` (production) or ``no-reply@dev.rola.si``
       (dev).
   * - Parameters
     - SecureString parameters ``/rola/<env>/db-password``,
       ``/rola/<env>/django-secret-key``, ``/rola/<env>/smtp-username`` and
       ``/rola/<env>/smtp-password``. ECS passes them to the containers when
       a task starts.
   * - Edge
     - The CloudFront distribution, which caches nothing. The web ACL
       ``rola-<env>`` in ``us-east-1``: Amazon's IP reputation list, the
       known bad inputs, and a rate rule of 2,000 requests per address in 5
       minutes that only counts. The viewer certificate in ``us-east-1``,
       the load balancer's certificate, and the Free plan subscription.
   * - DNS
     - A and AAAA alias records of the site at the zone apex, and the
       record ``origin.<zone>`` of the load balancer while the stack runs.
   * - Logs
     - Log group ``/rola/<env>/app``, kept for 7 days (see `Logs`_).
   * - Schedules
     - ``rola-<env>-clearsessions`` and ``rola-<env>-deleteorphanphotos``
       (see `Weekly commands`_), and ``rola-<env>-db-stop`` while the stack
       is off, all in the schedule group ``rola-<env>``, the only group whose
       schedules the scheduler role trusts.
   * - Production only
     - The alarms and their topics (see `Alarms`_), and a weekly AWS Backup
       of the database into the vault ``rola-production``, kept for 35
       days.

The settings that the containers receive are in
``infra/modules/stack/locals.tf``. Among them, ``ROLA_NUM_PROXIES`` is 3,
because CloudFront, the load balancer and nginx each append to
``X-Forwarded-For``, and ``ROLA_USE_S3`` is on, with the credentials of the
task role.

The roots' outputs, for example ``cluster_name``, ``job_family`` and
``deploy_role_arn``, are listed in ``infra/envs/<env>/outputs.tf``. Read one
with ``tofu output -raw <name>`` in that root.

Missing pieces
==============

These changes are not in the repository yet. ``tofu apply`` works without
them:

* ``.github/workflows/build.yml`` must build the images for arm64 and push
  them with the role ``rola-github-publish``. A new
  ``.github/workflows/deploy.yml`` must register the app and job families
  from the templates, run ``migrate --noinput`` and ``createcachetable`` as
  a one-off job task, and then update the service, with the role
  ``rola-<env>-deploy`` from the GitHub environments ``dev`` and
  ``production``. The request limits keep their counters in the cache
  table, so without ``createcachetable`` every limited request fails. Until
  the workflow exists, the families ``rola-<env>-app`` and
  ``rola-<env>-job`` exist only where someone registered them by hand, and
  without them the weekly commands and `One-off commands`_ have nothing to
  run.
* :doc:`deployment`, :doc:`transfer` and ``.env.example`` must describe
  their Fargate counterparts: the logs, ``ROLA_NUM_PROXIES`` of 3, and a
  data transfer without a Compose ``db`` service.

Prerequisites
=============

* OpenTofu 1.13. CI uses 1.13.9; the roots accept any 1.x release from
  1.13.
* AWS CLI version 2, ``jq``, and the Session Manager plugin for ECS Exec.
  The database switch of dev runs the AWS CLI on the laptop.
* The AWS CLI profile ``rola``, an IAM Identity Center (SSO) profile for the
  account with administrator access. Every root's provider and backend use
  it, and the providers refuse to run against any other account. Log in
  before a session:

  .. code-block:: shell

     aws sso login --profile rola

  The commands on this page that call the AWS CLI expect:

  .. code-block:: shell

     export AWS_PROFILE=rola AWS_REGION=eu-central-1

* A ``local.auto.tfvars`` in each root. The repository is public, so the
  account ID and the email addresses are not committed. Git ignores
  ``*.auto.tfvars``. Copy each root's ``local.auto.tfvars.example`` and fill
  in:

  .. list-table::
     :header-rows: 1
     :widths: 30 70

     * - Root
       - Variables
     * - ``infra/bootstrap``
       - ``aws_account_id``
     * - ``infra/account``
       - ``aws_account_id``; ``alert_email``, which must equal the confirmed
         address of the ``rola-alerts`` subscription exactly; and
         ``budget_email``, for the budget and the anomaly alerts.
     * - ``infra/envs/dev``
       - ``aws_account_id``
     * - ``infra/envs/production``
       - ``aws_account_id`` and ``alert_email``, for the production alarms.

  ``github_repository`` is committed in the ``terraform.tfvars`` of the
  account root and of both environment roots.

First apply
===========

Run each step from the repository root, and read each plan before
answering ``yes``.

#. Bootstrap. The root creates the bucket that holds its own state, so its
   first apply keeps the state locally, and then moves it into the bucket.
   The override file must not be committed; Git ignores ``*_override.tf``:

   .. code-block:: shell

      cd infra/bootstrap
      printf 'terraform {\n  backend "local" {}\n}\n' > backend_override.tf
      tofu init
      tofu apply
      rm backend_override.tf
      tofu init -migrate-state

   Answer ``yes`` when ``init`` asks to copy the state. Once ``tofu plan``
   shows no changes, delete the local ``terraform.tfstate`` and
   ``terraform.tfstate.backup``.

#. Account:

   .. code-block:: shell

      cd infra/account
      tofu init
      tofu plan

   Import the email subscription first, because no import block names it:

   .. code-block:: shell

      topic=$(aws sns list-topics --profile rola --region eu-central-1 \
        --query "Topics[?ends_with(TopicArn, ':rola-alerts')].TopicArn | [0]" \
        --output text)
      tofu import aws_sns_topic_subscription.alerts_email "$(
        aws sns list-subscriptions-by-topic --profile rola \
          --region eu-central-1 --topic-arn "$topic" \
          --query 'Subscriptions[0].SubscriptionArn' --output text)"

   The plan then imports 8 more resources and must replace none of the 9.
   For them it may change only tags, and the email subscription's
   ``confirmation_timeout_in_minutes`` and ``endpoint_auto_confirms``, which
   an import does not read. If the plan fails on the subscription's
   ``prevent_destroy``, ``alert_email`` differs from the subscribed address.
   Then apply it with ``tofu apply``.

#. Images. The publish job, one of the `Missing pieces`_, pushes them to
   ``rola-backend`` and ``rola-frontend``.

#. GitHub. Create the environments ``dev`` and ``production`` in the
   repository's settings. For each, set "Deployment branches and tags" to
   selected branches and allow only ``main``; for ``production`` also add a
   required reviewer. The deploy roles trust the environment name alone,
   which carries no branch, so these rules are what keeps a workflow on
   another branch from assuming a deploy role.

#. Dev. It starts off, so it needs no image:

   .. code-block:: shell

      cd infra/envs/dev
      tofu init
      tofu apply

   This takes about 20 to 25 minutes, most of it for the database and the
   distribution. The database is created and then stopped.

   The service's first task definition is the template, whose image tag
   ``unreleased`` does not exist. Switch dev on with no task, run the
   deploy workflow for dev, then start the task:

   .. code-block:: shell

      tofu apply -var running=true -var desired_count=0
      tofu apply -var running=true

   Run the deploy workflow between the two applies. A deployment whose
   tasks cannot start trips the circuit breaker, which rolls the service
   back to its last completed revision: the one without the load balancer.
   With no task, the deployment that attaches the load balancer completes,
   and scaling up afterwards is not a deployment.

#. Production. Check that AWS Backup may back up RDS in the Region; the
   command must print ``true``:

   .. code-block:: shell

      aws backup describe-region-settings --query 'ResourceTypeOptInPreference.RDS'

   The first apply starts no task, because no release exists yet:

   .. code-block:: shell

      cd infra/envs/production
      tofu init
      tofu apply -var desired_count=0

   Confirm the two subscriptions to ``rola-production-alerts``, one in
   ``eu-central-1`` and one in ``us-east-1``, from the messages sent to
   ``alert_email``. Run the deploy workflow for production, then start the
   task:

   .. code-block:: shell

      tofu apply

   Until then, the alarms ``rola-production-no-healthy-host`` and
   ``rola-production-no-running-task`` are in alarm.

Production always passes ``running = true`` to the module, so no
command-line variable can switch it off.

Switching dev on and off
========================

Dev is off by default. Off, only what keeps its state is billed, about 3.5
USD a month: the database's 20 GiB of storage and its backups, the objects
in the buckets, and the database's hours between the weekly restart by AWS
and the next 03:00 UTC, at most a day each week. Running adds about 0.09
USD an hour. From
``infra/envs/dev``, switch it on with:

.. code-block:: shell

   tofu apply -var running=true

and off again with a plain:

.. code-block:: shell

   tofu apply

Switching on takes about 10 minutes, most of it for starting the database.
OpenTofu creates the load balancer, its listener and rule and the record
``origin.dev.rola.si``, starts the database and waits until it accepts
connections, then scales the service to one task and enables the weekly
schedules. CloudFront may answer 502 for up to 15 minutes after the apply,
while resolvers still remember that ``origin.dev.rola.si`` did not exist.

Switching off scales the service to zero, removes the load balancer, its
listener and rule and the ``origin`` record, disables the weekly schedules,
and stops the database. CloudFront then answers with an error. The
distribution, the web ACL, the certificates, the zone, the database with
its data, the buckets, the parameters and the log group stay.

ACM renews a certificate only while a service uses it, so the load
balancer's certificate is not renewed while dev is off, and an expired one
is never renewed. After dev has been off for months, the plan of the
switch-on fails on the listener's check; switch on with a new certificate,
which takes a few minutes:

.. code-block:: shell

   tofu apply -var running=true -replace=module.stack.aws_acm_certificate.origin

AWS starts a stopped database again after seven days. While dev is off, the
schedule ``rola-dev-db-stop`` therefore stops it every day at 03:00 UTC. On
most days the database is already stopped and the call fails; the schedule
does not retry it.

The database is started and stopped by ``infra/modules/stack/scripts/db-power.sh``,
which OpenTofu runs on the laptop, because the provider cannot start a
stopped instance. It waits for the database to settle, for up to an hour,
and does nothing if the database is already in the wanted state.

RDS refuses to change a stopped instance, and OpenTofu changes the
instance before it starts it. Change a database setting of dev, including
its password (see `Secrets`_), only while dev is already on. If it is off,
switch it on first, then make the change and apply a second time:

.. code-block:: shell

   tofu apply -var running=true
   # Make the change, then:
   tofu apply -var running=true

If an apply failed on the stopped instance, start the database with the
switch's script and apply again. For a password rotation, raise
``db_password_version`` once more, because the parameter was already
rewritten:

.. code-block:: shell

   ../../modules/stack/scripts/db-power.sh start rola-dev
   tofu apply -var running=true

The deploy workflow runs migrations, so deploy to dev only while it is on.
ECR keeps the newest 60 tagged images of each repository, so the release
that an idle dev last ran may be gone. Then switch dev on as for its first
start: ``tofu apply -var running=true -var desired_count=0``, the deploy
workflow, and ``tofu apply -var running=true``. If a switch-on deployment
failed, run ``tofu apply -var running=true`` again, which attaches the load
balancer again.

Secrets
=======

.. list-table::
   :header-rows: 1
   :widths: 22 38 40

   * - Secret
     - Where it lives
     - In the state
   * - Database password
     - RDS and ``/rola/<env>/db-password``
     - No. Generated by an ephemeral resource and written through write-only
       arguments.
   * - Django secret key
     - ``/rola/<env>/django-secret-key``
     - No, as for the password.
   * - SMTP credentials
     - The access key of ``rola-<env>-smtp``, ``/rola/<env>/smtp-username``
       and ``/rola/<env>/smtp-password``
     - Yes: the provider has no write-only access key. The key can only
       send mail from the stack's address.
   * - Origin secret
     - The ``X-Origin-Verify`` header of the distribution and the load
       balancer's rule
     - Yes: both store it readably, and anyone who may read the
       distribution's configuration can read it.

The state also holds the email addresses of ``local.auto.tfvars``. The state
bucket is private, encrypted and versioned, and refuses requests without
TLS; only administrators of the account can read it.

ECS reads the parameters when a task starts. Each rotation therefore ends
with a new deployment of the same release, which replaces the running
tasks. From ``infra/envs/<env>``:

.. code-block:: shell

   aws ecs update-service --cluster "$(tofu output -raw cluster_name)" \
       --service "$(tofu output -raw service_name)" --force-new-deployment
   aws ecs wait services-stable --cluster "$(tofu output -raw cluster_name)" \
       --services "$(tofu output -raw service_name)"

A one-off job task reads them again on its own start.

The rotations set module arguments in ``infra/envs/<env>/main.tf``, so each
one is a reviewed commit. Each argument's default is the first generation,
``1``. Keep the new values in ``main.tf`` afterwards: going back to the
default would rotate again. In dev, switch the stack on before a rotation
that touches the database, and apply the rotation with
``-var running=true``.

Origin secret
-------------

The load balancer accepts every generation in ``origin_secret_ids``, and
CloudFront sends ``origin_secret_active``, so no request fails:

#. Add the new generation and apply:

   .. code-block:: terraform

      origin_secret_ids = ["1", "2"]

#. Switch CloudFront to it, apply, and wait until the distribution is
   deployed:

   .. code-block:: terraform

      origin_secret_ids    = ["1", "2"]
      origin_secret_active = "2"

   .. code-block:: shell

      aws cloudfront wait distribution-deployed --id "$(tofu output -raw distribution_id)"

#. Remove the old generation and apply:

   .. code-block:: terraform

      origin_secret_ids    = ["2"]
      origin_secret_active = "2"

The tasks do not use the origin secret, so no deployment is needed.

Database password
-----------------

Set ``db_password_version = 2`` (one more than the current generation),
apply (in dev, which must already be on, with ``-var running=true``), then
start a new deployment.
PostgreSQL has one password, and Django keeps a connection for up to 60
seconds, so the running tasks fail new database connections until they are
replaced, for a minute or two. If the apply fails between RDS and the
parameter, they hold different passwords: raise the version again and
apply.

Django secret key
-----------------

Set ``django_secret_key_version = 2`` (one more than the current
generation), apply, then start a new deployment. Django admin sessions and
every activation and password-reset link sent before become invalid; the
login tokens of the API stay valid.

SMTP key
--------

IAM allows two access keys per user, so the generations overlap:

#. Add a key and switch the application to it, apply, then start a new
   deployment:

   .. code-block:: terraform

      smtp_key_ids    = ["1", "2"]
      smtp_active_key = "2"

#. Once the deployment is stable, remove the old key and apply:

   .. code-block:: terraform

      smtp_key_ids    = ["2"]
      smtp_active_key = "2"

Logs
====

Every container writes to the log group ``/rola/<env>/app``, which keeps
them for 7 days. It has no subscription or export, and no role in the
configuration may read it; only the account's administrators can. A
stream is named ``<container>/<container>/<task id>``, for example
``backend/backend/<task id>``. The database's logs stay in RDS.

Treat the group as confidential. It holds viewers' addresses, and nginx's
error log records the full request line of a failed request, so a line can
hold an activation or password-reset token, as "Logs" in
:doc:`deployment` describes. Whoever can read the group can use such a
link.

Follow a stack's output, or one container's:

.. code-block:: shell

   aws logs tail /rola/production/app --follow
   aws logs tail /rola/production/app --since 1h --log-stream-name-prefix backend/

One-off commands
================

ECS Exec
--------

ECS Exec opens a shell or a command in a running task's ``backend``
container, for example for the interactive ``createsuperuser``. The cluster
records no session output. A session ends after 20 minutes without input.

.. code-block:: shell

   task=$(aws ecs list-tasks --cluster rola-production --service-name rola-production-app \
       --query 'taskArns[0]' --output text)
   aws ecs execute-command --cluster rola-production --task "$task" --container backend \
       --interactive --command "python manage.py createsuperuser"

Job tasks
---------

A management command that needs no input runs as its own task from the job
family, which holds the deployed release. It runs in the service's subnets
and security group, with the task role. From ``infra/envs/<env>``, for
example the dry run of ``deleteorphanphotos`` in production:

.. code-block:: shell

   cd infra/envs/production
   cluster=$(tofu output -raw cluster_name)
   subnets=$(tofu output -json public_subnet_ids | jq -r 'join(",")')
   group=$(tofu output -raw service_security_group_id)
   task=$(aws ecs run-task --cluster "$cluster" \
       --task-definition "$(tofu output -raw job_family)" \
       --launch-type FARGATE \
       --network-configuration "awsvpcConfiguration={subnets=[$subnets],securityGroups=[$group],assignPublicIp=ENABLED}" \
       --overrides '{"containerOverrides":[{"name":"job","command":["python","manage.py","deleteorphanphotos","--dry-run"]}]}' \
       --query 'tasks[0].taskArn' --output text)
   aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$task"
   aws ecs describe-tasks --cluster "$cluster" --tasks "$task" \
       --query 'tasks[0].containers[0].exitCode' --output text
   aws logs tail "$(tofu output -raw log_group_name)" --since 1d --log-stream-name-prefix "job/job/${task##*/}"

The family name without a revision runs its latest revision. The task
needs a public address, because the subnets have no NAT gateway. ``aws ecs
wait tasks-stopped`` gives up after 10 minutes; run it again for a longer
command. Without an override, the job container runs ``manage.py check
--deploy``.

Contest exports
---------------

For a contest whose download does not complete (see "Contest downloads" in
:doc:`deployment`), a job task writes the archive with ``exportcontest`` and
uploads it to the export bucket, whose name the job container has in
``EXPORT_BUCKET``. With the variables of `Job tasks`_ set, and the
contest's id in ``id``:

.. code-block:: shell

   id=<contest id>
   command="python manage.py exportcontest $id /tmp/contest-$id.zip && python -c 'import boto3, os, sys; boto3.client(\"s3\", region_name=os.environ[\"ROLA_AWS_REGION_NAME\"]).upload_file(sys.argv[1], os.environ[\"EXPORT_BUCKET\"], sys.argv[2])' /tmp/contest-$id.zip contest-$id.zip"
   task=$(aws ecs run-task --cluster "$cluster" \
       --task-definition "$(tofu output -raw job_family)" \
       --launch-type FARGATE \
       --network-configuration "awsvpcConfiguration={subnets=[$subnets],securityGroups=[$group],assignPublicIp=ENABLED}" \
       --overrides "$(jq -nc --arg command "$command" '{containerOverrides: [{name: "job", command: ["sh", "-c", $command]}]}')" \
       --query 'tasks[0].taskArn' --output text)
   aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$task"
   aws ecs describe-tasks --cluster "$cluster" --tasks "$task" \
       --query 'tasks[0].containers[0].exitCode' --output text

An exit code of 0 means the archive is in the bucket. The archive holds the
entrants' photographs, so download it into a directory that no other
account on the laptop can read:

.. code-block:: shell

   install -d -m 700 ~/rola-export
   aws s3 cp "s3://$(tofu output -raw export_bucket)/contest-$id.zip" ~/rola-export/

The bucket deletes the archive after 7 days. A job task has 20 GiB of
ephemeral storage, which must hold the archive.

Weekly commands
===============

Every Monday at 04:00 UTC, the schedules ``rola-<env>-clearsessions`` and
``rola-<env>-deleteorphanphotos`` each start a job task with that management
command. Each command has its own schedule, so a failing one does not skip
the other. They run the job family's latest revision, the deployed release.
While dev is off, both are disabled.

A schedule only starts the task. Whether the command succeeded shows only in
its log stream:

.. code-block:: shell

   aws logs tail /rola/production/app --since 1d --log-stream-name-prefix job/

Alarms
======

Only production has alarms; dev is usually off, and the alarms that treat
missing data as breaching would fire then. The thresholds are starting
values. Each alarm mails ``alert_email`` when it fires and when it clears,
through the topic ``rola-production-alerts`` in its Region:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Alarm
     - Fires when
   * - ``rola-production-target-5xx``
     - The application answered 5 or more requests with a 5xx status in
       each of two 5-minute periods.
   * - ``rola-production-no-healthy-host``
     - The load balancer has had no healthy task for 3 minutes.
   * - ``rola-production-no-running-task``
     - The service has had no running task for 3 minutes.
   * - ``rola-production-db-free-storage``
     - The database has less than 4 GiB of free storage. Storage grows on
       its own up to 50 GiB.
   * - ``rola-production-db-freeable-memory``
     - The database has had less than 100 MiB of freeable memory for 15
       minutes.
   * - ``rola-production-db-surplus-credits``
     - The database was billed for surplus CPU credits in the last hour,
       because it used up its burst credits.
   * - ``rola-production-cloudfront-5xx`` (in ``us-east-1``)
     - More than 5 % of the site's responses had a 5xx status in each of two
       5-minute periods.

The account's own alarms notify ``rola-alerts``:
``rola-ses-bounce-rate`` fires at a bounce rate of 4 %, and
``rola-ses-complaint-rate`` at a complaint rate of 0.08 %. AWS reviews an
account at 5 % and 0.1 %, and may pause its sending at 10 % and 0.5 %.

CloudFront plan
===============

Each distribution is on CloudFront's flat-rate Free plan, through
``aws_pricingplanmanager_subscription.site``. The subscription covers the
distribution, its web ACL and, while ``plan_attach_zone`` is true, the
stack's hosted zone.

While the plan is subscribed, the web ACL cannot be replaced or detached.
Rule changes are made in place, but the web ACL's name ``rola-<env>`` must
never change, because a new name replaces it. The plan allows at most five
rules, a managed rule group counting as one, and no custom cache or origin
request policies.

The subscription depends on the distribution and the web ACL, so a
``tofu destroy`` cancels it first; a Free plan is cancelled at once. To
cancel it on its own, set ``plan_tier = null`` in the root's ``main.tf`` and
apply. If the subscription is refused because of the zone, set
``plan_attach_zone = false`` and apply again.

Tearing down dev
================

Dev passes the settings that let one run delete it: no deletion protection
on the database or the load balancer, no final snapshot, and buckets that
are emptied on deletion. From ``infra/envs/dev``:

.. code-block:: shell

   tofu destroy -target=module.stack

The zone ``dev.rola.si`` and its CAA record stay, so the delegation from
Cloudflare keeps working; the zone also refuses deletion through
``prevent_destroy``. Deleting the distribution takes 10 to 15 minutes. If RDS
refuses to delete the stopped database, start it with the switch's script,
then run the destroy again:

.. code-block:: shell

   ../../modules/stack/scripts/db-power.sh start rola-dev
   tofu destroy -target=module.stack

The deploy workflow's revisions of ``rola-dev-app`` and ``rola-dev-job`` are
not in the state and stay. They cost nothing; deregister them with ``aws ecs
deregister-task-definition`` if they are not wanted.

Unproven so far
===============

The dev stack has been applied and has served a release that was pushed and
registered by hand. These points are still open:

* The weekly schedules naming the job family without a revision: the
  schedules exist, but none has run a task yet.
* The deploy role's ``RegisterTaskDefinition`` scoped to its stack's
  families. If ECS authorizes the call against ``*`` only, the deploy fails
  closed.
* The load balancer detaching from the service when dev is switched off,
  and attaching again at the next switch-on.
* What only production creates: the alarms and the backup plan.
* The site over IPv6: the ``AAAA`` records exist, but no request has come
  from an IPv6 network.
