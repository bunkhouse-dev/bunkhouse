# The Bunkhouse website and docs

Built with [Hugo](https://gohugo.io/), searched with [Pagefind](https://pagefind.app/).
Both scripts run every tool in rootless podman, so nothing needs installing but
podman. The pinned versions are in [versions.env](versions.env).

```sh
site/build.sh          # build into site/public, then check every link
site/serve.sh [PORT]   # serve on 127.0.0.1:PORT (8790 by default), rebuilding as files change
```

Behind an HTTPS proxy, give `serve.sh` the URL people open:
`BASE_URL=https://docs.example.com/ site/serve.sh`. The top of
[serve.sh](serve.sh) has the other settings.

How pages are written, for people and models alike: [WRITING.md](WRITING.md).

## Where things are

- `content/`: the marketing pages, whose HTML is in `layouts/` (`home.html`,
  `features.html`, `get-started.html`, `safety.html`, `support.html`), and the docs'
  own pages under `content/docs/`.
- `assets/css/site.css`: the one stylesheet.
- The docs' own pages are Markdown under `content/docs/`: the quickstart, install
  and how it works, `concepts/` and `guides/`. Their examples are tested: see below.
- The Reference publishes the repo's contracts where they are, under
  `docs/contracts/`. [data/docs.toml](data/docs.toml) lists the files and their
  pages; `content/docs/_content.gotmpl` makes the pages, each titled by its file's
  first `# ` heading. Edit those files in `docs/`, never a copy here: there is none.
  A link between them, such as `C2-signed-envelopes.md#limits`, becomes a link to
  the page.
- The command reference is generated from the command tree on every build
  (`internal/cli/cliref`, run by `TestCommandReference` in `cmd/bunkhouse`) into
  `_generated/`, which Git ignores. Change a command's help, not the reference.
- `linkcheck/`: the check `build.sh` runs on the built site.

## Tested examples

`cmd/bunkhouse/docs_test.go` reads the pages under `content/docs/` and fails when they
and the command disagree:

- every `bunkhouse` command in a code block or in inline code must be a command, and
  every option it gives one that the command's help lists;
- a ```` ```sh ```` block preceded by `<!-- tested -->` runs, line by line, against a
  policy directory made for the test, in the order of the guides listed in
  `docsStory` there. Its lines are `bunkhouse` commands, `cp` and `mkdir -p`.

`<!-- pending: NAME -->` marks the text up to the next heading as waiting for work
that has not landed, such as a command that is still a stub. Its commands are not
checked; look for these marks when that work lands.

```sh
go test ./cmd/bunkhouse -run 'TestDocs'
```
