# infra

The OpenTofu configuration of Rola's AWS stacks. Nothing here is applied by
CI; [docs/aws.rst](../docs/aws.rst) describes what it creates, the order of
the first apply, releases and deploys, switching dev on and off, rotations
and teardown.

- `bootstrap/`: the state bucket, which holds every root's state.
- `account/`: what exists once per account: the image repositories, the
  GitHub publish role, account settings, SES, the account alerts, the
  budget and the audit trail.
- `modules/stack/`: everything one environment needs.
- `envs/dev/` and `envs/production/`: each environment's Route 53 zone and
  its call of the module; production also holds its database's key.
- `scripts/deploy.sh`: deploys a published release to a stack. The
  workflow `.github/workflows/deploy.yml` runs it, and it also runs from a
  laptop.

Each root needs an untracked `local.auto.tfvars`; copy its
`local.auto.tfvars.example`.

From the repository root, check the formatting, validate the roots, test
the deploy script and lint the shell scripts, without AWS credentials.
`make infra-test` runs the tests in `scripts/tests/` against stand-ins for
the AWS CLI, curl and sleep and needs bash and jq; `make shellcheck` needs
Docker:

```shell
make infra-fmt
make infra-validate
make infra-test
make shellcheck
```
