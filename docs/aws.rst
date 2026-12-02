==============
AWS deployment
==============

``infra/`` describes Rola's two AWS stacks, dev and production, in OpenTofu.
Each stack has its own VPC. In each, CloudFront passes requests to an
Application Load Balancer and a Fargate task, which uses RDS PostgreSQL, S3
and SES. This
page is for the operator who applies the configuration: what it creates,
releases and deploys, the order of the first apply, switching dev on and
off, the secrets and their rotation, logs, one-off commands, alarms and
teardown. :doc:`deployment` describes the Compose deployment on one server.

The configuration is applied by hand from a laptop. CI only checks the
formatting, validates the roots and tests the deploy script (see
:doc:`contributing`), with no AWS credentials. GitHub Actions publishes the
images and deploys releases (see `Releases`_).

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
       alerts, the budget and the audit trail.
   * - ``infra/envs/dev``
     - ``envs/dev/terraform.tfstate``
     - The zone ``dev.rola.si`` and its CAA record, and the dev stack.
   * - ``infra/envs/production``
     - ``envs/production/terraform.tfstate``
     - The zone ``staging.rola.si`` and its CAA record, the key of the
       production database, and the production stack. The site stays on
       ``staging.rola.si`` until the launch.

``infra/modules/stack`` is the stack. Apart from their zones and the
production database's key, the environment roots differ only in the
arguments they pass to it in their ``main.tf``.

The account root
----------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Resource
     - Settings
   * - ECR repositories ``rola-backend`` and ``rola-frontend``
     - Immutable tags, a scan on every push, and lifecycle rules that keep
       the newest 10 production releases and the newest 60 tagged images
       (see `Retention`_).
   * - Role ``rola-github-publish``
     - Assumed through the OIDC provider
       ``token.actions.githubusercontent.com``, only by a run on the ``main``
       branch of ``.github/workflows/build.yml`` as it is on ``main``; reads
       and pushes images of the two repositories only.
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
     - Imported. ``budget_limit_usd`` sets its limit, 150 USD by default; it
       mails at 80 and 100 % of the actual cost and at 100 % of the
       forecast. Production is expected to cost about 90 USD a month before
       tax and dev a few dollars while it is off. The budget counts tax, and
       the account is charged 22 % VAT, so production comes to about
       110 USD, and the first notification, at 120 USD, means that something
       costs more than planned. The budget is an alert, not a cap.
   * - Anomaly monitor ``rola-services``
     - Imported, with the subscription ``rola-daily-anomalies``, which mails
       once a day about anomalies of 10 USD or more.
   * - Trail ``rola-audit``
     - Multi-Region, with the global services' events and log file
       validation. It records management events only: data events, such as
       each request for a photograph, are not recorded. The logs go to the
       bucket ``rola-si-audit-trail``, which keeps them for 365 days and is
       private, encrypted and TLS only.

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
       placeholder image tag ``unreleased``. A deploy (see `Releases`_)
       copies them with the release's image tag into three families:
       ``rola-<env>-migrate``, a copy of the job template that only runs the
       migrations; ``rola-<env>-app``, which the service runs; and
       ``rola-<env>-job``. The latest revision of the app and job families
       is always a release. OpenTofu sets the service's task definition only
       when it creates the service. An apply that changes the containers'
       settings or sizes therefore only changes the templates: deploy the
       running release again afterwards to bring the change to the service
       and to the job family. ``--force-new-deployment`` alone restarts the
       old configuration. Change ``mail_from_address`` and deploy in one go:
       the SMTP user may send only from the new address as soon as the
       apply ends. The job family's one container, ``job``, runs the weekly
       commands and one-off management commands.
   * - Roles
     - ``rola-<env>-task-execution`` starts tasks, ``rola-<env>-task`` is
       what the containers run as, ``rola-<env>-scheduler`` runs the
       schedules, and ``rola-<env>-deploy`` is assumed only by a run of
       ``.github/workflows/deploy.yml`` as it is on ``main``, from the GitHub
       environment ``<env>``. The deploy role can read the images and add a
       tag to an existing one, register only its own stack's three families,
       run only the migrate family, and only in its own cluster, stop the
       tasks of its own cluster, update its own service, and pass only its
       own stack's roles. It can still place a task of its own stack in any
       subnet and security group of the account, because ECS has no
       condition key for them on ``RunTask``; only the other stack's
       secrets, which it cannot read, protect that stack's database. The
       stacks also share the registry, and ECR has no condition key for an
       image's tag, so either stack's deploy role can give a published image
       any unused tag, including the other stack's release tags. Full
       separation needs one account per environment.
   * - Database
     - RDS ``rola-<env>``: PostgreSQL 18 on ``db.t4g.micro``, 20 GiB of gp3
       that grows to 50 GiB, encrypted, TLS only. In production the
       instance, its snapshots and its backups are encrypted with the
       customer managed key ``alias/rola-production-database``, which the
       production root holds, so that it stays when the stack is destroyed.
       Snapshots under it can be shared with another account once the
       key's policy admits that account; snapshots under the AWS managed
       key of RDS, which dev uses, cannot. Point-in-time recovery for 14
       days, 1 day in dev. Production has deletion protection and keeps a
       final snapshot on deletion. Backups run at 01:00 UTC and
       maintenance on Tuesdays at 02:00 UTC. In production a change to the
       instance other than its password waits for that maintenance window;
       dev applies changes at once.
   * - Storage
     - Private buckets ``rola-<env>-media-<suffix>`` for the photographs and
       ``rola-<env>-export-<suffix>`` for contest exports, which are deleted
       after 7 days. In production the media bucket keeps an earlier version
       of an object for 30 days after it is replaced or deleted; dev keeps
       none. The task role reads, writes and deletes in the media bucket and
       may only upload to the export bucket.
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
     - A CloudFront distribution, which caches nothing, for the site and
       one for each extra site (see `Extra sites`_), all in front of the
       load balancer. Each has its own web ACL in ``us-east-1``,
       ``rola-<env>`` for the site and ``rola-<env>-<key>`` for an extra
       site: Amazon's IP reputation list, the known bad inputs, and a rate
       rule of 2,000 requests per address in 5 minutes that only counts.
       Each also has its own viewer certificate in ``us-east-1`` and its own
       Free plan subscription, which also covers the site's hosted zone, or
       an extra site's delegated zone. The load balancer has one
       certificate.
   * - DNS
     - A and AAAA alias records of the site at the zone apex, the
       validation records of the site's certificates, and the record
       ``origin.<zone>`` of the load balancer while the stack runs. An extra
       site's records are in the hosted zone that the root keeps for its
       host name when the owner delegates the name to us, and otherwise in
       DNS that someone else runs.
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
task role. ``ALLOWED_HOSTS`` holds the site's name followed by the extra
sites' host names, and ``ROLA_FRONTEND_URL``, which account emails link to,
is the site. A root's ``extra_sites`` and ``delegated_zones`` come from its
untracked ``local.auto.tfvars`` (see `Extra sites`_).

The roots' outputs, for example ``cluster_name``, ``job_family`` and
``deploy_role_arn``, are listed in ``infra/envs/<env>/outputs.tf``. Read one
with ``tofu output -raw <name>`` in that root.

Releases
========

A release is a commit of ``main`` whose two images are in the registry,
each tagged with the commit's full 40-character SHA. CI publishes the head
commit of each push to ``main`` that passes its checks. A commit that was
not the head of a push, such as an earlier commit of a rebase-merged pull
request, has no images and cannot be deployed. A deploy, started by hand,
brings one release to one stack.

Publishing
----------

On every push to ``main``, once every other job of the run has passed, the
``publish`` job of ``.github/workflows/build.yml`` runs once for
``rola-backend`` and once for ``rola-frontend``. It assumes
``rola-github-publish``, builds the image of the push's head commit, its
production target for ``linux/arm64`` without provenance or SBOM
attestations, and pushes it with the commit SHA as its tag. Pull requests,
the weekly run and runs in forks never publish. A later push to ``main``
does not cancel a running build, so the head of each push that passes is
published.

The job is the only publisher, so on its first attempt it fails if the tag
already exists: the tag would name an image that the job did not build.
Tags are immutable, so a re-run of the job finds the image that an earlier
attempt pushed and skips the build. A later attempt cannot tell an image
that an earlier attempt pushed from one that something else pushed, and
accepts it.

The job fails before it assumes the role if the repository secret
``AWS_ACCOUNT_ID`` is not set, and for the frontend also if the repository
variable ``VITE_SENTRY_DSN`` is not set (see `First apply`_). The two
images publish independently, so one of them may be published while the
other failed. A deploy refuses such a commit until a re-run of the failed
job publishes the missing image.

Deploying
---------

Start the ``deploy`` workflow from the repository's Actions tab, on the
``main`` branch, or with the GitHub CLI:

.. code-block:: shell

   gh workflow run deploy.yml -f environment=dev
   gh workflow run deploy.yml -f environment=production -f tag=<commit sha>

Without ``tag``, it deploys the commit that the run is on, the head of
``main`` when the workflow was started. ``tag`` takes the full SHA of any
published release. Start it on ``main`` only: the deploy roles trust only
``deploy.yml`` as it is on ``main``, so a run on another branch fails when
it assumes the role. The run checks out its commit of ``main`` for the
deploy script, so the current script deploys an older release too.

The job runs in the GitHub environment ``dev`` or ``production``, and a
production deploy waits for the required reviewer's approval. One deploy
per stack runs at a time, and one more can wait for it. A further deploy to
the same stack replaces the waiting one: GitHub cancels the older pending
run. A production run that waits for approval holds the stack's queue until
it is approved or rejected. A run is stopped after 55 minutes.

The workflow runs the script with ``exec``, so a cancelled or timed-out run
signals the script itself: it stops a running migration task and fails
with "The deploy was interrupted." and what that leaves behind (see `When a
deploy fails`_). GitHub gives it about ten seconds. The workflow's last
step runs in any case and stops the migration task if the script did not
manage to.

What a deploy does
------------------

``infra/scripts/deploy.sh`` does the work, in this order:

#. It checks its arguments: ``dev`` or ``production``, and a SHA of 40
   lowercase hexadecimal digits.
#. It checks that both repositories hold an image with that tag.
#. It reads the service ``rola-<env>-app``, which must be active and
   attached to the load balancer. The service has a load balancer only
   while the stack is switched on. The script keeps the service's network
   configuration and desired count.
#. It registers a revision of ``rola-<env>-migrate``: the job template with
   every image tagged with the release.
#. It runs that revision as a one-off task in the service's subnets and
   security group, with the command ``python manage.py migrate --noinput &&
   python manage.py createcachetable``. The request limits keep their
   counters in the cache table, so without ``createcachetable`` every
   limited request fails. It checks the task up to 90 times, 10 seconds
   apart, about 15 minutes, and stops it if it is still running then. A
   check that cannot be read is retried; only five unreadable checks in a
   row end the deploy. The migration succeeded only if the ``job``
   container exited with 0.
#. It registers a revision of ``rola-<env>-app`` from the app template and
   points the service at it, without changing the desired count. It checks
   the service up to 100 times, 15 seconds apart, about 25 minutes, until
   that deployment is the service's only one, its rollout is completed, and
   all its tasks run. As for the migration task, only five unreadable
   checks in a row end the deploy. The rollout fails if the deployment
   circuit breaker marks it as failed, or if another deployment replaces
   it, as the circuit breaker's rollback does.
#. It registers a revision of ``rola-<env>-job`` from the job template. The
   weekly commands and `One-off commands`_ run the job family's latest
   revision, so the job family gets the release only once the service runs
   it. The migrations have a family of their own for the same reason: a
   failed deploy leaves the job family on the release that the service
   runs.
#. It tags both images ``release-<env>-<sha>`` as well. A production
   release tag keeps them in the registry; a dev release tag is only a
   label (see `Retention`_). An image that already carries the tag is left
   as it is.
#. If the service's desired count is above zero, it requests
   ``/api/v1/contests`` from the site that ``ROLA_FRONTEND_URL`` names in
   the app revision until the site answers 200, up to 12 times, 10 seconds
   apart, about 2 minutes. With a desired count of 0, no task runs, and the
   script skips the check.

The workflow's log is public. The script therefore prints task definitions
as ``family:revision`` and tasks by their short ID, and prints AWS errors
with ARNs and 12-digit numbers, such as account IDs, replaced. It never
prints a task definition's JSON, the service's events or a container's
output. It adds one line with the outcome to the run's summary, also when
it refuses wrong arguments ("The deploy was refused: wrong arguments.").
It exits with 0 when the release is deployed, with 2 when it refused
before it changed anything, and with 1 when it failed after that.

``make infra-test`` tests the script against stand-ins for the AWS CLI,
``curl`` and ``sleep``, without credentials (see :doc:`contributing`).

When a deploy fails
-------------------

The script's failure message says what failed and ends with what the
failure leaves behind. It is the last line that the script prints, except
when the script stops a running migration task on its way out: then
"Stopping migration task <id>." follows it, or "Could not stop migration
task <id>; stop it by hand." if that fails. The run's summary carries the
outcome in either case. An interrupted run, by Ctrl-C or a cancelled or
timed-out workflow, fails with "The deploy was interrupted." and what the
step it was in leaves behind, and stops a running migration task. A
command that fails without a message of its own stops the deploy with
"The deploy stopped at an unexpected error." and what the step leaves
behind. Both exit with 2 before the first registration and with 1 after
it.

.. list-table::
   :header-rows: 1
   :widths: 28 36 36

   * - Failure
     - What it leaves
     - Next
   * - Refused, exit code 2: wrong arguments, a missing ``aws``, ``jq`` or
       ``curl``, an image that is not published, a service that is not
       active, a stack that is switched off, or an AWS error or interruption
       before the first registration
     - Nothing changed.
     - For an image that is not published, re-run its failed publish job.
       A commit that was not the head of a push never had a publish job:
       deploy the head of that push instead. Otherwise install the missing
       tool, switch the stack on (see `Switching dev on and off`_) or log
       in again. Then deploy again.
   * - The migration task could not be registered or started, failed, did
       not finish within 90 checks (about 15 minutes), or could not be read
       five times in a row
     - The service and the job family still run the previous release. The
       database may hold the migrations that completed before the failing
       one.
     - If the task ran, read its output (below), fix the cause in a new
       commit, and deploy that commit. Otherwise deploy again.
   * - The app revision could not be registered or the service not
       updated, after a successful migration
     - The database is migrated; the service and the job family still run
       the previous release.
     - Deploy again.
   * - The rollout failed or was replaced
     - The database is migrated. After a failed rollout, the circuit
       breaker returns the service to the previous release, which then runs
       on the new schema. A replaced rollout leaves the service on whatever
       replaced it, the circuit breaker's rollback or another change. The
       job family still runs the previous release.
     - Find the cause in the service's events and the ``backend`` log
       stream (see `Logs`_), then deploy a fix. The previous release keeps
       working only because each migration works with both releases (see
       `Rollback`_).
   * - The rollout could not be followed to its end, after the service was
       updated: the service has no primary deployment of the new revision,
       the rollout did not complete within 100 checks (about 25 minutes),
       the service could not be read five times in a row, or the run was
       interrupted
     - ECS may still complete the rollout. The job family still runs the
       previous release, and the images may carry no release tag.
     - Deploy again.
   * - The job family could not be registered or the images not tagged,
       after the rollout completed
     - The service runs the new release, but the job family or the release
       tags were not updated.
     - Deploy again.
   * - The site does not answer, exit code 1 after "Deployed, but the site
       does not answer", or the app revision names no
       ``ROLA_FRONTEND_URL`` to check
     - The release is deployed: the service, the job family and the release
       tags.
     - Check the site, the alarms and the ``frontend`` and ``backend`` log
       streams. For up to 15 minutes after dev is switched on, CloudFront
       may answer 502 (see `Switching dev on and off`_).
   * - An interruption or an unexpected error during the check of the site
     - The release is deployed; only the check of the site did not finish.
     - Check the site.

After a failed migration, the script prints the command that reads the
task's output, with the task's ID. The log group is readable by the
account's administrators only (see `Logs`_):

.. code-block:: shell

   aws logs tail /rola/<env>/app --since 1d --log-stream-name-prefix job/job/<task id>

Rollback
--------

To roll back, deploy the previous release by its SHA with ``tag``. The
runs of the ``deploy`` workflow name the SHA they deployed, ``Deploy <sha>
to <env>``. The deploy runs ``migrate`` again, which applies nothing,
because migrations are not reversed: the earlier release runs on the newer
schema. That works because each migration must work with both the release
before it and its own, as "Migrations" in :doc:`contributing` requires.

Retention
---------

Each repository has two lifecycle rules. The first keeps the newest 10
images tagged ``release-production-*``; the second keeps the newest 60
tagged images. An image that the first rule matches, one with a production
release tag, cannot be expired by the second rule, which still counts it
among its 60. Dev's release tags are labels only and match no rule of their
own, so deploying a commit to dev never shortens its life, and the image of
the release that an idle dev last ran expires once 60 newer tagged images
are pushed (see `Switching dev on and off`_).

Newest means pushed most recently, not deployed most recently. A rollback
to an image older than the newest 10 production releases therefore does
not keep it: once the rule counts 10 newer images with a production
release tag, the image of the release that production runs expires, and a
task that starts after that cannot pull its image. Deploy a newer release
before that happens.

From a laptop
-------------

The script also runs from the repository root on a laptop, with the
`Prerequisites`_. This is also the way to deploy when GitHub is
unavailable, for a release whose images are already published:

.. code-block:: shell

   aws sso login --profile rola
   AWS_PROFILE=rola AWS_REGION=eu-central-1 infra/scripts/deploy.sh <env> <commit sha>

It then runs with the administrator profile instead of the deploy role,
needs no reviewer for production, and does not wait for a deploy that the
workflow is running: check the Actions tab first. Interrupting it with
Ctrl-C stops a running migration task.

Model changes before the first production deployment
-----------------------------------------------------

Until the first production deployment, each app has one migration,
``0001_schema``, which a model change regenerates (see "Migrations" in
:doc:`contributing`). ``migrate`` finds nothing to apply on a database that
applied the previous ``0001_schema``, so a deploy does not bring a model
change to dev's existing database: its schema stays as it was, and dev's
database must be recreated instead.

Missing pieces
==============

These changes are not in the repository yet. ``tofu apply`` works without
them:

* :doc:`deployment`, :doc:`transfer` and ``.env.example`` must describe
  their Fargate counterparts: the logs, ``ROLA_NUM_PROXIES`` of 3, and a
  data transfer without a Compose ``db`` service.

Prerequisites
=============

* OpenTofu 1.13. CI uses 1.13.9; the roots accept any 1.x release from
  1.13.
* AWS CLI version 2, ``jq``, ``curl``, and the Session Manager plugin for
  ECS Exec. The database switch of dev and a deploy from the laptop (see
  `From a laptop`_) run the AWS CLI there.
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

  An environment root's ``local.auto.tfvars`` also holds its
  ``extra_sites`` and ``delegated_zones``, if it has any (see
  `Extra sites`_).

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

#. GitHub. In the repository's settings:

   * Create the environments ``dev`` and ``production``. For each, set
     "Deployment branches and tags" to selected branches and allow only
     ``main``; for ``production`` also add a required reviewer, who approves
     each production deploy.
   * Add the repository secret ``AWS_ACCOUNT_ID`` with the account's ID. It
     is a secret only so that GitHub masks the ID in the public logs.
   * Add the repository variable ``VITE_SENTRY_DSN`` with the Sentry DSN
     that the production frontend image is built with.
   * Add a ruleset for ``main`` that lets only the repository's
     administrator update it. The publish role trusts any run of
     ``build.yml`` on ``main``, and the deploy roles trust ``deploy.yml`` as
     it is on ``main``, so whoever can change ``main`` can change what runs
     with their credentials.

#. Images. The ``publish`` job of ``.github/workflows/build.yml`` pushes
   them to ``rola-backend`` and ``rola-frontend`` (see `Publishing`_). If
   the latest run on ``main`` ran before the previous steps, re-run it.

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

   The database is created empty: only a deploy runs migrations. Confirm
   the two subscriptions to ``rola-production-alerts``, one in
   ``eu-central-1`` and one in ``us-east-1``, from the messages sent to
   ``alert_email``. Run the deploy workflow for production, then start the
   task:

   .. code-block:: shell

      tofu apply

   Until then, pass ``-var desired_count=0`` to every plan and apply of
   this root: with a task, the service keeps trying to start the template,
   whose image does not exist. The alarms
   ``rola-production-no-healthy-host`` and
   ``rola-production-no-running-task`` are in alarm, and
   ``rola-production-cloudfront-5xx`` fires whenever the site is requested,
   because the load balancer answers 503 without a task.

   The database's password is generated in the run that creates the
   database and its parameter. If that run stops after one of the two was
   created, the next run gives the other a different password: raise
   ``db_password_version`` for it, as for a rotation (see `Secrets`_).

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

A deploy runs migrations, so it refuses a stack that is switched off, before
it changes anything (see `What a deploy does`_). The registry keeps dev's
releases only as long as any other tagged image (see `Retention`_), so the
image of the release that an idle dev last ran may be gone. Then switch dev
on as for its first start:
``tofu apply -var running=true -var desired_count=0``, the deploy workflow,
and ``tofu apply -var running=true``. If a switch-on
deployment failed, run ``tofu apply -var running=true`` again, which
attaches the load balancer again.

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

#. Switch CloudFront to it, apply, and wait until every distribution,
   the extra sites' too, is deployed:

   .. code-block:: terraform

      origin_secret_ids    = ["1", "2"]
      origin_secret_active = "2"

   .. code-block:: shell

      for id in $(tofu output -raw distribution_id) \
        $(tofu output -json extra_sites | jq -r '.[].distribution_id'); do
        aws cloudfront wait distribution-deployed --id "$id"
      done

#. Remove the old generation and apply:

   .. code-block:: terraform

      origin_secret_ids    = ["2"]
      origin_secret_active = "2"

The tasks do not use the origin secret, so no deployment is needed.

Database password
-----------------

Raise ``db_password_version`` in the root's ``main.tf`` by one (a root that
does not set it is at ``1``), apply (in dev, which must already be on, with
``-var running=true``), then start a new deployment.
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
       5-minute periods. Each extra site's distribution has its own,
       ``rola-production-<key>-cloudfront-5xx``.
   * - ``rola-production-<key>-certificate-expiry`` (in ``us-east-1``)
     - An extra site's certificate expires in less than 45 days. ACM renews
       60 days before the expiry, so the renewal failed, most likely
       because the site's validation record no longer resolves (see
       `Extra sites`_).

The account's own alarms notify ``rola-alerts``:
``rola-ses-bounce-rate`` fires at a bounce rate of 4 %, and
``rola-ses-complaint-rate`` at a complaint rate of 0.08 %. AWS reviews an
account at 5 % and 0.1 %, and may pause its sending at 10 % and 0.5 %.

CloudFront plan
===============

Each distribution is on CloudFront's flat-rate Free plan, through its own
``aws_pricingplanmanager_subscription.site``. A plan covers one
distribution with the names of one apex domain, which is why an extra site
has a distribution of its own (see `Extra sites`_). The site's subscription
covers its distribution, its web ACL and, while ``plan_attach_zone`` is
true, the stack's hosted zone. An extra site's covers its distribution, its
web ACL and, while ``plan_attach_zone`` is true, its delegated zone if it
has one.

Each web ACL counts its rate rule on its own, so an address can send the
limit's number of requests through every site's host name before the rule
acts.

An account gets three Free plans. Dev and production take two, so one
extra site in the account can be on the Free plan; another needs a paid
``plan_tier`` or the end of dev's plan.

While a plan is subscribed, its web ACL cannot be replaced or detached.
Rule changes are made in place, but the web ACL's name must never change,
because a new name replaces it: ``rola-<env>`` for the site, and
``rola-<env>-<key>`` for an extra site, so an extra site's key must not
change either. The plan allows at most five rules, a managed rule group
counting as one, and no custom cache or origin request policies.

A subscription depends on its distribution and web ACL, so a
``tofu destroy`` cancels it first; a Free plan is cancelled at once. To
cancel the site's plan on its own, set ``plan_tier = null`` in the root's
``main.tf`` and apply. An extra site is always on a plan: its
``plan_tier`` picks the tier, ``FREE`` when it is left out. If the site's
subscription is refused because of the zone, set
``plan_attach_zone = false`` and apply again.

Extra sites
===========

An extra site is a host name in a zone that is not ours, for example
``contests.example.org``, that a stack serves besides its own site. It has
its own distribution, web ACL ``rola-<env>-<key>``, viewer certificate and
plan, in front of the same load balancer, so it serves the same
application; account emails still link to the site. A root lists its extra
sites in ``extra_sites``, by a short key that becomes part of their
resource names, and the host names that their owners delegate to us in
``delegated_zones``. Both are in the root's untracked ``local.auto.tfvars``,
because the repository does not name other owners' host names:

.. code-block:: terraform

   extra_sites = {
     contests = { host_name = "contests.example.org" }
   }

   delegated_zones = {
     "contests.example.org" = { interim_address = "203.0.113.7" }
   }

The load balancer's certificate does not name an extra site and does not
need to: CloudFront accepts an origin certificate that matches either the
origin's name, ``origin.<zone>``, or the ``Host`` header that it forwards.

A site's records are either in a hosted zone of ours that the owner
delegates the host name to, or in the owner's DNS. The delegated zone is
preferred: OpenTofu writes every record, and the cutover and its rollback
are each one apply.

With a delegated zone
---------------------

The root keeps a hosted zone for each host name in ``delegated_zones``.
While its ``interim_address`` is set, the host name's A record points at
that IPv4 address, the server that the site moves from; without it, the
same record is an alias of the site's distribution. Add a site in this
order:

#. Add the host name to ``delegated_zones``, with ``interim_address`` if
   the site runs elsewhere today, and apply. The root's
   ``delegated_zones`` output lists the zone's name servers.

#. Have the owner replace the host name's records with NS records that
   list those name servers. A parent zone cannot hold an NS record set
   and other records of the same name, so the old records go in the same
   change, and the interim address must be in our zone before that, or
   the site is unreachable. Wait until ``dig NS contests.example.org``
   shows our name servers.

#. Add the site to ``extra_sites`` and apply. The certificate validates
   through a record in the delegated zone, which resolves only once the
   delegation does: an apply that ran before that fails when the
   validation times out after 30 minutes. The certificate stays, and the
   next apply waits for it again.

#. Deploy the running release again. The apply adds the host name to
   ``ALLOWED_HOSTS`` in the template families only (see the task
   definitions in `One stack`_), and until the deploy, Django refuses
   requests for it with 400.

#. Check that the site answers before the host name points at it. The
   deploy's own check asks only the main site. This request reaches the
   new distribution under the site's host name and must answer 200:

   .. code-block:: shell

      curl --silent --output /dev/null --write-out '%{http_code}\n' \
        --connect-to contests.example.org:443:<distribution_domain_name>:443 \
        https://contests.example.org/api/v1/contests

   ``distribution_domain_name`` is in the root's ``extra_sites`` output.

#. Cut over: remove ``interim_address`` and apply. The A record changes in
   place into an alias of the site's distribution, and the AAAA alias and
   the CAA record that allows only ``amazon.com`` appear. Resolvers keep
   the address for up to its TTL, 300 seconds, so some viewers reach the
   old server for a few minutes more. To go back, set ``interim_address``
   again and apply. Once the host name no longer points at the old server,
   that server cannot renew a certificate for it.

The delegation must stay: ACM renews the certificate through the zone, and
the site resolves only through it. If the owner removes the NS records,
the site is unreachable at once, and in production the alarm
``rola-production-<key>-certificate-expiry`` fires 45 days before its
certificate expires.

To remove a site, remove it from ``extra_sites`` and apply. The plan
cancels the site's plan first, as described in `CloudFront plan`_, then
deletes its records in the zone, its distribution, which takes 10 to 15
minutes, its web ACL, its certificate and its alarm. Deploy again to remove
the host name from ``ALLOWED_HOSTS``. Then have the owner remove the NS
records, and only after that remove the host name from
``delegated_zones`` and apply, which deletes the zone. The name servers
that a deleted zone leaves in someone's delegation could be claimed by a
zone of another AWS account, which would then answer for the host name.

Without a zone
--------------

OpenTofu cannot write to the other zone, so whoever runs it creates the
site's two records. Add a site in this order:

#. Have the validation record of the site's certificate created first. ACM
   gives the same record for a host name in every Region and for every
   certificate of the account, so it can be read before the site is added:
   request a certificate for the name, read its record, and delete it:

   .. code-block:: shell

      arn=$(aws acm request-certificate --region us-east-1 \
        --domain-name contests.example.org --validation-method DNS \
        --query CertificateArn --output text)
      aws acm describe-certificate --region us-east-1 --certificate-arn "$arn" \
        --query 'Certificate.DomainValidationOptions[0].ResourceRecord'
      aws acm delete-certificate --region us-east-1 --certificate-arn "$arn"

   If the record is still empty, describe the certificate again after a few
   seconds. Once the site is added, the root's ``extra_sites`` output shows
   the same record under ``validation_record``.

#. Add the site to ``extra_sites`` and apply. The apply waits until ACM has
   found the validation record and issued the certificate, for at most 30
   minutes, so the record must exist before the apply; then it creates the
   distribution. An apply that ran before the record existed fails at that
   timeout. The certificate stays, and
   ``tofu state show 'module.stack.aws_acm_certificate.viewer["<key>"]'``
   shows its record under ``domain_validation_options``.

#. Deploy the running release again, for ``ALLOWED_HOSTS``, as with a
   delegated zone.

#. Check that the site answers with the ``curl`` request above, before
   anyone points the host name at it.

#. Have the host name pointed at ``distribution_domain_name`` from the
   ``extra_sites`` output with a CNAME. The CNAME may also point at a name
   of ours that points at the distribution, so that we can move the site
   later without the other party. For a host name that is a CNAME, ACM
   reads the CAA records at the CNAME's target, and then at the host name's
   own parents, never at the target's parents; if such a record exists, it
   must allow ``amazon.com``. A zone's apex cannot be a CNAME, so an extra
   site is a name below the apex unless the other DNS offers an alias
   record for it.

The validation record must stay: ACM renews the certificate through it. If
the other zone drops it, that site's certificate stops renewing and the
site fails once it expires; the other sites are not affected. In
production the alarm ``rola-production-<key>-certificate-expiry`` fires 45
days before that.

To remove a site, have its CNAME removed, then remove the site from
``extra_sites`` and apply. The plan cancels the site's plan first, as
described in `CloudFront plan`_, then deletes its distribution, which takes
10 to 15 minutes, its web ACL, its certificate and its alarm. Deploy again
to remove the host name from ``ALLOWED_HOSTS``. The validation record can
then go too.

Tearing down dev
================

Dev passes the settings that let one run delete it: no deletion protection
on the database or the load balancer, no final snapshot, and buckets that
are emptied on deletion. From ``infra/envs/dev``:

.. code-block:: shell

   tofu destroy -target=module.stack

If dev has extra sites without a zone, have their CNAMEs removed first, as
`Extra sites`_ describes: the destroy deletes their distributions, and a
CNAME in someone else's zone would keep pointing at a distribution name that
is gone.

The zone ``dev.rola.si`` and its CAA record stay, so the delegation from
Cloudflare keeps working; the zone also refuses deletion through
``prevent_destroy``. The delegated zones and their CAA records stay too, so
that their owners' delegations keep listing our name servers; the records
that the stack writes in them, its sites' A, AAAA and validation records,
go with the stack. Deleting the distribution takes 10 to 15 minutes. If RDS
refuses to delete the stopped database, start it with the switch's script,
then run the destroy again:

.. code-block:: shell

   ../../modules/stack/scripts/db-power.sh start rola-dev
   tofu destroy -target=module.stack

The deploys' revisions of ``rola-dev-migrate``, ``rola-dev-app`` and
``rola-dev-job`` are not in the state and stay. They cost nothing;
deregister them with ``aws ecs deregister-task-definition`` if they are not
wanted. The images and their ``release-dev-*`` tags belong to the account
root and stay too.

Unproven so far
===============

Both stacks have been applied; production has no release yet. The publish
job has pushed both images from ``main``, and the deploy workflow has
deployed a release to dev with the deploy role. Both roles therefore accept the ``job_workflow_ref``
claim of an ordinary workflow job, and ECS authorizes the deploy role's
``RegisterTaskDefinition`` against its stack's families. From a laptop with
the administrator profile, ``infra/scripts/deploy.sh`` has also deployed a
release whose migrations fail, and a release whose tasks cannot start, which
the circuit breaker rolled back. These points are still open:

* The weekly schedules naming the job family without a revision: the
  schedules exist, but none has run a task yet.
* The deploy role adding the release tag to an image: the release that the
  workflow deployed carried its tag already. If the role may not write the
  tag, the deploy fails after the rollout and says so.
* What only production has: its alarms have notified nobody yet, and its
  backup plan has not run.
* The site over IPv6: the ``AAAA`` records exist, but no request has come
  from an IPv6 network.
* Extra sites: none has been added yet, so neither a certificate validated
  through another zone's record nor a second distribution in front of the
  load balancer has been tried. Nor has a delegated zone on an extra site's
  Free plan, or the switch of a delegated zone's A record in place from an
  address to an alias.
