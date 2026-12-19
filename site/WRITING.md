# Writing for the site

How the website and docs are written. Give this whole file to anyone, person or model,
who writes or rewrites a page.

Readers are sysadmins and engineers on a team of about ten. They want to get a thing
done and know what's safe.

## Keep it tight

A page says what the reader needs and stops. When you rewrite a page, it should come
out shorter, not longer. Every sentence must help the reader do or understand
something. Cut:

- sentences about the page itself ("This page follows...", "In this guide...")
- restatements, recaps and wind-ups
- explaining what a command's output already says
- transitions that only narrate
- flourishes like "...is the whole job"

## The voice

An experienced engineer on the team writing the page they wish they'd had: direct,
friendly, plain, a little informal. Contractions. Short paragraphs. Varied sentence
length. Words like "so", "but" and "usually" where they carry logic.

- **Lead with what most readers need.** Rare cases go lower, under a "Details"
  heading, or become a link.
- **Let the commands carry the example.** Use one concrete case (`ml-research`,
  `gpu-07`, `hf-token`) and say only what isn't obvious from the commands. Never
  narrate the example.
- **Opinions only when they change what the reader does**, one or two per page at
  most ("Most teams only need `--env`.").
- **A table only for a real lookup**, such as how each OS asks for a value.

## Never

Em dashes, colon chains (a sentence that pivots on a colon), semicolons in prose, "not
X but Y", rhetorical questions, "Here's how", "That's it", "simply", "seamless",
"quietly", "under the hood", "out of the box", "just works", a punchy closing line per
section, bold lead-ins on every bullet, lists of exactly three for rhythm.

## Facts

The docs must say what the code does. You may move, group, shorten or cut a detail to a
link, but don't make anything untrue, don't add a claim you haven't checked in the
code, and don't drop a caveat that protects someone: who can read or reach something,
root and sudo, signing, rotation, revocation, removal, secrets written to disk, what
stays behind on uninstall. A detail you cut must stay findable on another page, in the
command help or in a "Details" section. The contracts in `docs/contracts/` hold the
full promises; the docs explain.

## Mechanics

- Keep every `<!-- tested -->` code block byte for byte and in order; tests run them in
  sequence. Keep `<!-- pending: ... -->` markers with their lines. See
  [README.md](README.md#tested-examples).
- Keep front matter. If you change a heading, find links to its old anchor and fix
  them.
- Links between docs pages are site paths (`/docs/...`), never relative.
- Made-up names only in examples (ana, omar, tim, sarah, priya). No real people.
- Marketing pages (`layouts/*.html`) stay short and never gain warning boxes or
  caveat paragraphs. The tagline, the home page's "Sound familiar?" paragraph and punch
  line, the hero note, and card and section titles are the owner's: change them only
  when asked.
- Before you finish: `site/build.sh` must end "every link resolves", and
  `go test ./cmd/bunkhouse -run 'TestDocs'` must pass.
