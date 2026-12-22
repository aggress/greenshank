# Security policy

Greenshank installs software on your machines, so a flaw in it can matter more than a
flaw in most tools. Please report one privately.

## Supported versions

Only the latest 0.x minor release gets security fixes.

| Version | Supported |
| ------- | --------- |
| latest 0.x minor | yes |
| anything older | no: upgrade first |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Security** tab of this repository,
then **Report a vulnerability**. Please don't open a public issue, and don't send it by
email.

You'll get a first reply within 7 days. It helps to include:

- the version (`gshank --version`, `gshank-server --version`) and the OS;
- what an attacker needs first (a local account, a project's push rights, a target's
  ssh key, a network position);
- the steps, or a small proof of concept;
- what they gain.

## Disclosure

Once a fix is released, we publish a GitHub security advisory that credits the reporter
(unless you'd rather not be named).

The trust boundaries and the defaults are described in
[docs/security-model.md](docs/security-model.md).
