# infra

The OpenTofu configuration of Rola's AWS stacks. Nothing here is applied by
CI; [docs/aws.rst](../docs/aws.rst) describes what it creates, the order of
the first apply, switching dev on and off, rotations and teardown.

- `bootstrap/`: the state bucket, which holds every root's state.
- `account/`: what exists once per account: the image repositories, the
  GitHub publish role, account settings, SES, the account alerts and the
  budget.
- `modules/stack/`: everything one environment needs.
- `envs/dev/` and `envs/production/`: each environment's Route 53 zone and
  its call of the module.

Each root needs an untracked `local.auto.tfvars`; copy its
`local.auto.tfvars.example`.

From the repository root, check the formatting and validate the roots,
without AWS credentials:

```shell
make infra-fmt
make infra-validate
```
