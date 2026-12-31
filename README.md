<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/nottonight-logo-dark.svg">
    <img src="docs/logo/nottonight-logo-light.svg" alt="NotTonight" width="420">
  </picture>
</p>

# NotTonight

A local credential broker for coding agents: read-only by default, everything else needs your yes.

> **Status: early preview.** Do not use it against accounts you care about.

- NotTonight assumes that whoever approves a request understands the IAM policy being shown.
- Approval grants permissions for a time, not one command.

## Use

You need Go, [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) (`sbx`) and an AWS profile with a temporary session, for example from `aws login`.

**1. Build, outside of everything that a sandbox can see.** Otherwise the agent could replace the broker that you start.

```sh
CGO_ENABLED=0 go build -o ~/.local/bin/nottonight ./cmd/nottonight
sbx cp ~/.local/bin/nottonight my-sandbox:/home/agent/.local/bin/nottonight
```

If the host is not Linux, build the copy for the sandbox with `GOOS=linux`.

**2. Let the sandbox reach the broker**, and nothing else on the host:

```sh
sbx policy allow network --sandbox my-sandbox localhost:8765
```

**3. Start the broker on the host**, one per sandbox, in a terminal of its own with at least 72 columns:

```sh
nottonight serve --profile acme --account 111122223333 \
  --sandbox my-sandbox --customer Acme --environment test \
  --mounted ~/work/acme
```

- Name **every** mounted directory with its own `--mounted`. `sbx inspect my-sandbox` lists them. The broker does not start if the audit log lies in one of them.
- `--confirm y` replaces the four-digit code by a plain `y`. It is easier to confirm by habit.
- `nottonight serve -h` lists all flags.

**4. Connect the sandbox.** Open a shell in it with `sbx exec -it my-sandbox bash`, and paste the two `export` lines that the broker shows. Then create `~/.aws/config` in the sandbox, so that AWS tools fetch read-only credentials by themselves:

```ini
[default]
credential_process = /home/agent/.local/bin/nottonight creds
region = eu-central-1
```

Use the profile `default`, or set `AWS_REGION`: `elevate` removes `AWS_PROFILE` for the approved command, and a region that is only set in another profile is then lost.

Start the agent from this shell, because it needs the variables. After a restart of the broker the token is a new one.

**5. Ask for more.** The agent writes a policy into a file and runs:

```sh
nottonight elevate --policy req.json --goal "Upload the report" --reason "Baseline is read-only" \
  -- aws s3 cp report.csv s3://example-bucket/report.csv
```

The example needs the AWS CLI, which the `claude` sandbox does not contain by default. You see the request in the terminal of the broker. After your yes exactly this command runs. Otherwise nothing runs, and the exit code is 125.

The question stays open for two minutes. Claude Code ends a shell command after two minutes by default, so set `BASH_DEFAULT_TIMEOUT_MS=240000` in the sandbox before you start it.

See the [spec](docs/spec.md) and the [internal architecture](docs/architecture.md).

License: [Apache 2.0](LICENSE)
