// Package cliref writes the website's command reference from a program's
// command tree: one Markdown page per top-level command, holding the help of
// that command and of every command under it, and an index page for the
// program.
//
// The help comes from the commands themselves. cliref runs "<command> -h" for
// each one, in-process, as a person would type it, so the reference says
// exactly what the program says. A group answers with the dispatcher's list of
// its commands. A leaf answers with its own usage. Run the commands from an
// empty working directory with an empty home: a leaf parses its options before
// it reads anything, but cliref cannot know that of every leaf.
//
// The pages are for Hugo: each starts with JSON front matter, giving its
// title, the title the sidebar shows and its place in the list.
package cliref

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"bunkhouse.io/internal/cli"
)

// Page is one page of the reference.
type Page struct {
	// File is the page's file name: "_index.md" for the program, and the
	// command's name with ".md" for a top-level command.
	File string

	// Body is the whole file, front matter included.
	Body []byte
}

// Pages returns the reference of p: the index page first, then one page per
// top-level command in the order help lists them. It fails if a command's -h
// does not succeed, except for a command that is declared and not written
// yet, which its page says.
func Pages(ctx context.Context, p *cli.Program) ([]Page, error) {
	top, err := help(ctx, p, nil)
	if err != nil {
		return nil, err
	}
	var index bytes.Buffer
	writeFrontMatter(&index, frontMatter{
		Title:       "Command reference",
		Description: fmt.Sprintf("Every %s command and its options, from the command's own help.", p.Name),
	})
	fmt.Fprintf(&index, "Every command and its options, as `%s <command> -h` prints them. "+
		"This reference is generated from the commands themselves.\n\n", p.Name)
	writeHelp(&index, top)

	pages := []Page{{File: "_index.md", Body: index.Bytes()}}
	for i, c := range p.Commands {
		var b bytes.Buffer
		writeFrontMatter(&b, frontMatter{
			Title:       p.Name + " " + c.Name,
			LinkTitle:   c.Name,
			Description: c.Summary,
			Weight:      i + 1,
		})
		if err := writeCommand(ctx, &b, p, []string{c.Name}, c, true); err != nil {
			return nil, err
		}
		pages = append(pages, Page{File: c.Name + ".md", Body: b.Bytes()})
	}
	return pages, nil
}

// Write writes the reference of p into dir, which it makes if need be. It
// first removes every .md file already in dir, so that a command taken out of
// the program loses its page, and leaves any other file alone.
func Write(ctx context.Context, p *cli.Program, dir string) error {
	pages, err := Pages(ctx, p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	old, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		return err
	}
	for _, f := range old {
		if err := os.Remove(f); err != nil {
			return err
		}
	}
	for _, pg := range pages {
		if err := os.WriteFile(filepath.Join(dir, pg.File), pg.Body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// writeCommand writes c, the command at path, and everything under it. The
// top-level command's own help opens its page with no heading of its own; each
// command under it gets a heading with its full name.
func writeCommand(ctx context.Context, b *bytes.Buffer, p *cli.Program, path []string, c cli.Command, top bool) error {
	h, err := help(ctx, p, path)
	if err != nil {
		return err
	}
	if !top {
		fmt.Fprintf(b, "## %s %s\n\n", p.Name, strings.Join(path, " "))
	}
	// A group's help repeats its summary; a leaf's usage seldom does.
	if !strings.Contains(h.Text, c.Summary) {
		fmt.Fprintf(b, "%s\n\n", c.Summary)
	}
	writeHelp(b, h)
	for _, sub := range c.Subcommands {
		if err := writeCommand(ctx, b, p, append(slices.Clone(path), sub.Name), sub, false); err != nil {
			return err
		}
	}
	return nil
}

// usage is what one command printed for -h. An empty Text means the command is
// declared and not written yet.
type usage struct {
	Prog string
	Text string
}

// help runs "<prog> <path> -h" and returns what it printed. A group prints its
// help on standard output; a leaf's flag set usually prints on standard error.
// Either is taken, but not both.
func help(ctx context.Context, p *cli.Program, path []string) (usage, error) {
	prog := strings.Join(append([]string{p.Name}, path...), " ")
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	code := p.Run(ctx, env, append(slices.Clone(path), "-h"))

	if code == cli.ExitFailure && stdout.Len() == 0 && stderr.String() == prog+": not implemented yet\n" {
		return usage{Prog: prog}, nil
	}
	if code != cli.ExitOK {
		return usage{}, fmt.Errorf("%s -h: exit code %d, standard error %q", prog, code, stderr.String())
	}
	if stdout.Len() > 0 && stderr.Len() > 0 {
		return usage{}, fmt.Errorf("%s -h printed on standard output and on standard error", prog)
	}
	text := stdout.String() + stderr.String()
	if strings.TrimSpace(text) == "" {
		return usage{}, errors.New(prog + " -h printed nothing")
	}
	return usage{Prog: prog, Text: text}, nil
}

// writeHelp writes u as a block of plain text, fenced with more backticks than
// the text holds in a row.
func writeHelp(b *bytes.Buffer, u usage) {
	if u.Text == "" {
		fmt.Fprintf(b, "Not written yet: `%s` says so and does nothing.\n\n", u.Prog)
		return
	}
	fence := "```"
	for strings.Contains(u.Text, fence) {
		fence += "`"
	}
	fmt.Fprintf(b, "%stext\n%s", fence, u.Text)
	if !strings.HasSuffix(u.Text, "\n") {
		b.WriteByte('\n')
	}
	fmt.Fprintf(b, "%s\n\n", fence)
}

// frontMatter is the part of Hugo's front matter that the pages set.
type frontMatter struct {
	Title       string `json:"title"`
	LinkTitle   string `json:"linkTitle,omitempty"`
	Description string `json:"description,omitempty"`
	Weight      int    `json:"weight,omitempty"`
}

// writeFrontMatter writes fm as JSON front matter, which Hugo reads as the
// object that opens the file.
func writeFrontMatter(b *bytes.Buffer, fm frontMatter) {
	out, err := json.MarshalIndent(fm, "", "  ")
	if err != nil {
		panic(err) // a struct of strings and an int always marshals
	}
	b.Write(out)
	b.WriteString("\n\n")
}
