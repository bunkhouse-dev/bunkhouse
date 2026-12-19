package cliref

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
)

// leaf is a command with one option, whose -h prints its usage on standard
// error as a flag.FlagSet made the usual way does.
func leaf(name, summary string) cli.Command {
	return cli.Command{
		Name:    name,
		Summary: summary,
		Run: func(_ context.Context, env *cli.Env, args []string) int {
			fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
			fs.SetOutput(env.Stderr)
			fs.Bool("dry-run", false, "show the change and make none")
			fs.Usage = func() {
				fmt.Fprintf(env.Stderr, "usage: %s [options]\n\nOptions:\n", env.Prog)
				fs.PrintDefaults()
			}
			if err := fs.Parse(args); err != nil {
				return cli.ExitOK
			}
			return cli.ExitOK
		},
	}
}

func testProgram() *cli.Program {
	return &cli.Program{
		Name:    "demo",
		Summary: "A program to test the reference with.",
		Commands: []cli.Command{
			leaf("check", "Check the files."),
			{Name: "person", Summary: "Add and remove people.", Subcommands: []cli.Command{
				leaf("add", "Add a person."),
				cli.Stub("remove", "Remove a person."),
			}},
		},
	}
}

func pagesByFile(t *testing.T, p *cli.Program) map[string]string {
	t.Helper()
	pages, err := Pages(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	got := make(map[string]string)
	for _, pg := range pages {
		files = append(files, pg.File)
		got[pg.File] = string(pg.Body)
	}
	if want := []string{"_index.md", "check.md", "person.md"}; !slices.Equal(files, want) {
		t.Fatalf("pages %q, want %q", files, want)
	}
	return got
}

func TestPagesHoldEveryCommandsHelp(t *testing.T) {
	pages := pagesByFile(t, testProgram())

	for _, want := range []string{
		"usage: demo <command> [arguments]",
		"  check   Check the files.",
	} {
		if !strings.Contains(pages["_index.md"], want) {
			t.Errorf("the index page lacks %q:\n%s", want, pages["_index.md"])
		}
	}

	person := pages["person.md"]
	for _, want := range []string{
		"\n}\n\n```text\nusage: demo person <command> [arguments]\n\nAdd and remove people.\n",
		"\n## demo person add\n\nAdd a person.\n\n```text\nusage: demo person add [options]\n",
		"-dry-run\n",
		"\n## demo person remove\n\nRemove a person.\n\nNot written yet: `demo person remove` says so and does nothing.\n",
	} {
		if !strings.Contains(person, want) {
			t.Errorf("person.md lacks %q:\n%s", want, person)
		}
	}
	if strings.Contains(person, "## demo person\n") {
		t.Errorf("person.md has a heading for the page's own command:\n%s", person)
	}
}

func TestFrontMatterIsJSON(t *testing.T) {
	pages := pagesByFile(t, testProgram())
	tests := []struct {
		file string
		want frontMatter
	}{
		{"_index.md", frontMatter{Title: "Command reference", Description: "Every demo command and its options, from the command's own help."}},
		{"check.md", frontMatter{Title: "demo check", LinkTitle: "check", Description: "Check the files.", Weight: 1}},
		{"person.md", frontMatter{Title: "demo person", LinkTitle: "person", Description: "Add and remove people.", Weight: 2}},
	}
	for _, tt := range tests {
		head, _, found := strings.Cut(pages[tt.file], "\n}\n")
		if !found {
			t.Errorf("%s: no front matter", tt.file)
			continue
		}
		var got frontMatter
		dec := json.NewDecoder(strings.NewReader(head + "\n}"))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&got); err != nil {
			t.Errorf("%s: front matter: %v", tt.file, err)
		}
		if got != tt.want {
			t.Errorf("%s: front matter %+v, want %+v", tt.file, got, tt.want)
		}
	}
}

func TestHelpWithBackticksGetsALongerFence(t *testing.T) {
	var b bytes.Buffer
	writeHelp(&b, usage{Prog: "demo", Text: "use ```this``` and ````that````\n"})
	if want := "`````text\nuse ```this``` and ````that````\n`````\n\n"; b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}

func TestACommandWhoseHelpFailsStopsTheReference(t *testing.T) {
	tests := map[string]func(context.Context, *cli.Env, []string) int{
		"fails": func(_ context.Context, env *cli.Env, _ []string) int {
			fmt.Fprintln(env.Stderr, "no policy here")
			return cli.ExitFailure
		},
		"says nothing": func(context.Context, *cli.Env, []string) int { return cli.ExitOK },
		"says it twice": func(_ context.Context, env *cli.Env, _ []string) int {
			fmt.Fprintln(env.Stdout, "usage: demo bad")
			fmt.Fprintln(env.Stderr, "usage: demo bad")
			return cli.ExitOK
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			p := testProgram()
			p.Commands = append(p.Commands, cli.Command{Name: "bad", Summary: "Misbehave.", Run: run})
			if _, err := Pages(t.Context(), p); err == nil || !strings.Contains(err.Error(), "demo bad -h") {
				t.Errorf("Pages: error %v, want one about demo bad -h", err)
			}
		})
	}
}

func TestWriteReplacesOnlyPages(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"gone.md": "old page", "keep.txt": "not a page"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := Write(t.Context(), testProgram(), dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{"_index.md", "check.md", "keep.txt", "person.md"}; !slices.Equal(names, want) {
		t.Errorf("the directory holds %q, want %q", names, want)
	}
}
