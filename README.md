# Bunkhouse

Accounts, sudo, secrets and shared storage on every Linux box.

Everyone on your team gets their own login on every shared machine, with their SSH keys,
their dotfiles and sudo where you allow it. Add people and machines with a few commands
from your laptop, or mirror your team from Google or Microsoft. Everything lives in a
Git repo your team owns, and a small agent on each machine keeps it in step. There's no
server to run.

Machines: Debian, Ubuntu, RHEL, Rocky, Alma and Amazon Linux. Your laptop: macOS,
Windows or Linux.

Docs, guides and the full command reference are at [bunkhouse.io](https://bunkhouse.io).

## Install

While this repository is private, the installer comes through your GitHub login:

    gh release download --repo bunkhouse-dev/bunkhouse --pattern install.sh --output - | sh

On Windows, in PowerShell:

    gh release download --repo bunkhouse-dev/bunkhouse --pattern install.ps1 --output - | Out-String | iex

Both check the download against the release key.

## A first machine

    bunkhouse init
    bunkhouse machine add --ssh root@dev-01 --tags dev
    bunkhouse person add sarah "Sarah Chen" --github THEIR-HANDLE --group team

`init` makes your team's policy repo on GitHub and the keys that sign it. `machine add`
installs the agent over SSH and enrolls the machine. Once a change is merged, every
machine picks it up within a few minutes. The
[get started guide](https://bunkhouse.io/docs/get-started/) walks through it.

## What's in this repo

- `cmd/` and `internal/` hold the `bunkhouse` command, the `bunkhoused` agent and
  `bunkhouse-authorized-keys`, all in Go.
- `native/nss/` holds the small C module that lets the machine look up your team's
  accounts.
- `docs/contracts/` holds the exact promises and file formats. Start with
  [security-model.md](docs/contracts/security-model.md), which also lists every known
  limit.
- `models/` holds runnable models that check the signing and approval rules.
- `packaging/` holds the packages, installers and release scripts.
- `site/` holds the website and docs.

## Development

You need Go 1.27.5 or newer. CI uses the version on the `go` line of `go.mod`.

    go test ./...
    go vet ./...
    gofmt -l cmd internal

Without Go installed, run the same commands in the official image:

    podman run --rm -v "$PWD:/src" -w /src docker.io/library/golang:1.27.5 go test ./...

Two of the programs are fenced. `bunkhouse-authorized-keys` may link only the standard
library, `internal/authkeys` and `internal/version`, and `bunkhoused` must not link
packages only the CLI uses. [fence_test.go](internal/fence/fence_test.go) enforces it.

Docs changes go in the same pull request as the code they describe.
[site/README.md](site/README.md) says how to build the site and how the docs examples
are tested.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE)
