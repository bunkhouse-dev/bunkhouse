package main

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
)

// The docs' own pages, in site/content/docs. Two tests read them as they are:
//
//   - TestDocsCommandsExist: every bunkhouse command the docs show, in a code
//     block or in inline code, is a command of the tree, and every option it
//     gives is one that command's help lists.
//   - TestDocsExamples: the code blocks marked as tested run, page after page,
//     against a policy directory made for them, and each must succeed.
//
// The marks are HTML comments, which the site does not show:
//
//   - <!-- tested --> on the line before a ```sh block, blank lines allowed
//     between, marks it as tested. Each line of it is a bunkhouse command,
//     cp FROM TO, or mkdir -p DIR. A line ends at a # comment, and a \ at its end joins the
//     next line. ~/ is the home directory, and "< FILE" reads standard input
//     from FILE.
//   - <!-- pending: NAME --> marks what follows, up to the next heading, as
//     waiting for the work NAME, such as a command that is a stub today. Its
//     commands are not checked; every other stub the docs show fails.
//
// The examples are one team's story, told across the guides in the order of
// docsStory. They run in a home directory of their own, where the files a
// person would have to hand are already made (docsFixtures), after
// bunkhouse init --yes has made the organisation with the starter tag dev,
// the group team, and tim as its admin and its first person. Where a person
// at a terminal would answer a question, the test gives --yes; where they
// would type a secret's value, standard input holds one.
var docsDir = filepath.Join("..", "..", "site", "content", "docs")

// docsStory is the order the pages' tested blocks run in. A page with a
// tested block that is not here fails TestDocsExamples.
var docsStory = []string{
	"guides/people-and-groups.md",
	"guides/machines.md",
	"guides/sudo-and-admin-access.md",
	"guides/secrets.md",
	"guides/secrets-for-services.md",
	"guides/dotfiles.md",
	"guides/shared-folders-and-storage.md",
	"guides/seeing-who-has-access.md",
}

// docsMachines are the machines whose entries the story accepts, each with
// the tags its enroll line gave it. Each has its entry in NAME.txt, as the
// machine printed it.
var docsMachines = map[string]string{
	"dev-01": "tag:dev",
	"dev-02": "tag:dev",
	"gpu-07": "tag:gpu",
	"prod-1": "tag:prod",
}

// docBlock is one fenced code block of a page.
type docBlock struct {
	file    string // the page, relative to docsDir
	line    int    // the line of its opening fence
	lang    string
	body    []string // its lines, the fence's indent taken off
	tested  bool
	pending string // the work it waits for, or ""
}

// docMention is a bunkhouse command in inline code.
type docMention struct {
	file, text, pending string
	line                int
}

var (
	fenceRE   = regexp.MustCompile("^(\\s*)(```+)\\s*([A-Za-z0-9_-]*)")
	commentRE = regexp.MustCompile(`^\s*<!--\s*(.*?)\s*-->\s*$`)
	inlineRE  = regexp.MustCompile("`(bunkhouse [^`]+)`")
)

// readDocs reads every Markdown page under docsDir.
func readDocs(t *testing.T) ([]docBlock, []docMention) {
	t.Helper()
	var blocks []docBlock
	var mentions []docMention
	err := filepath.WalkDir(docsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".md" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(docsDir, path)
		b, m := parseDoc(filepath.ToSlash(rel), string(data))
		blocks, mentions = append(blocks, b...), append(mentions, m...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) == 0 {
		t.Fatalf("no code blocks under %s", docsDir)
	}
	return blocks, mentions
}

// parseDoc finds a page's code blocks, with their marks, and the bunkhouse
// commands in its inline code.
func parseDoc(file, text string) ([]docBlock, []docMention) {
	var blocks []docBlock
	var mentions []docMention
	lines := strings.Split(text, "\n")
	pending := ""
	var notes []string // the comments since the last line of text
	// para is the paragraph being read, its lines joined, so that inline
	// code that wraps onto the next line is read whole.
	para, paraLine := "", 0
	flush := func() {
		for _, c := range inlineRE.FindAllStringSubmatch(para, -1) {
			mentions = append(mentions, docMention{file: file, line: paraLine, text: c[1], pending: pending})
		}
		para = ""
	}
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "#") {
			flush()
			pending, notes = "", nil
			continue
		}
		if m := commentRE.FindStringSubmatch(l); m != nil {
			flush()
			if p, ok := strings.CutPrefix(m[1], "pending:"); ok {
				pending = strings.TrimSpace(p)
			}
			notes = append(notes, m[1])
			continue
		}
		if strings.TrimSpace(l) == "" {
			flush()
			continue
		}
		m := fenceRE.FindStringSubmatch(l)
		if m == nil {
			if para == "" {
				paraLine = i + 1
			}
			para += strings.TrimSpace(l) + " "
			notes = nil
			continue
		}
		flush()
		b := docBlock{file: file, line: i + 1, lang: m[3], pending: pending, tested: slices.Contains(notes, "tested")}
		indent, fence := m[1], m[2]
		for i++; i < len(lines); i++ {
			if strings.HasPrefix(strings.TrimSpace(lines[i]), fence) {
				break
			}
			b.body = append(b.body, strings.TrimPrefix(lines[i], indent))
		}
		blocks = append(blocks, b)
		notes = nil
	}
	flush()
	return blocks, mentions
}

// commands returns the commands of a block: in a console block the lines
// that start with "$ ", in any other the lines that are not comments, each
// with the lines that a \ joined to it.
func (b docBlock) commands() []string {
	var out []string
	cur := ""
	for _, l := range b.body {
		if b.lang == "console" {
			if cur == "" {
				c, ok := strings.CutPrefix(l, "$ ")
				if !ok {
					continue
				}
				l = c
			}
		} else if t := strings.TrimSpace(l); cur == "" && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		if c, ok := strings.CutSuffix(strings.TrimRight(l, " "), "\\"); ok {
			cur += c + " "
			continue
		}
		out = append(out, strings.TrimSpace(cur+l))
		cur = ""
	}
	return out
}

// splitWords splits a command line as sh would for the simple lines the
// docs hold: words, single and double quotes, and a # comment.
func splitWords(line string) ([]string, error) {
	var words []string
	var w strings.Builder
	inWord := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\'' || c == '"':
			end := strings.IndexByte(line[i+1:], c)
			if end < 0 {
				return nil, fmt.Errorf("an unclosed %c", c)
			}
			w.WriteString(line[i+1 : i+1+end])
			i += end + 1
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, w.String())
				w.Reset()
				inWord = false
			}
		case c == '#' && !inWord:
			i = len(line)
		case strings.IndexByte("|;&$`()*?", c) >= 0:
			return nil, fmt.Errorf("%q is more shell than the test runs", c)
		default:
			w.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, w.String())
	}
	return words, nil
}

// helps runs "bunkhouse PATH -h" once for each path and keeps the answer.
type helps map[string]clitest.Result

func (h helps) get(t *testing.T, path []string) clitest.Result {
	key := strings.Join(path, " ")
	if r, ok := h[key]; ok {
		return r
	}
	r := clitest.RunProgram(t, program(), append(slices.Clone(path), "-h")...)
	h[key] = r
	return r
}

// resolve takes the command words that follow bunkhouse and returns the
// command's path, such as [secret add], and its help.
func (h helps) resolve(t *testing.T, args []string) ([]string, clitest.Result, error) {
	var path []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			break
		}
		if len(path) > 0 {
			if r := h.get(t, path); !slices.Contains(clitest.Listed(r.Stdout), a) {
				break
			}
		}
		path = append(path, a)
		if len(path) == 1 {
			if r := h.get(t, path); r.Code != cli.ExitOK {
				return nil, r, fmt.Errorf("no command %q", a)
			}
		}
	}
	r := h.get(t, path)
	if len(path) == 0 {
		return path, r, nil
	}
	if sub := clitest.Listed(r.Stdout); len(sub) > 0 && len(args) > len(path) && !strings.HasPrefix(args[len(path)], "-") {
		return path, r, fmt.Errorf("bunkhouse %s has no command %q", strings.Join(path, " "), args[len(path)])
	}
	if r.Code != cli.ExitOK {
		return path, r, fmt.Errorf("bunkhouse %s is not written yet: %s", strings.Join(path, " "), strings.TrimSpace(r.Stderr))
	}
	return path, r, nil
}

// hasOption says whether help lists the option name, as -name or --name,
// in its options or in a usage line.
func hasOption(help, name string) bool {
	n := regexp.QuoteMeta(name)
	return regexp.MustCompile(`(?m)^\s+(-h, )?--?`+n+`(\s|,|=|$)`).MatchString(help) ||
		regexp.MustCompile(`(?m)^(usage:|\s+)\s*bunkhouse\b.*[\s\[(|]--?`+n+`(\s|=|\]|\)|\||$)`).MatchString(help)
}

// checkCommand checks one bunkhouse command line: the command exists and
// its help lists every option given.
func (h helps) checkCommand(t *testing.T, line string) error {
	words, err := splitWords(line)
	if err != nil {
		return err
	}
	if len(words) > 0 && words[0] == "sudo" {
		// A command run with sudo runs on a machine, which is Linux: the
		// Windows build has no machine side, such as status --host.
		if runtime.GOOS == "windows" {
			return nil
		}
		words = words[1:]
	}
	if len(words) == 0 || words[0] != "bunkhouse" {
		return nil
	}
	path, r, err := h.resolve(t, words[1:])
	if err != nil {
		return err
	}
	for _, w := range words[1+len(path):] {
		if !strings.HasPrefix(w, "-") || w == "-" {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
		if !hasOption(r.Stdout+r.Stderr, name) {
			return fmt.Errorf("bunkhouse %s has no option %s", strings.Join(path, " "), w)
		}
	}
	return nil
}

func TestDocsCommandsExist(t *testing.T) {
	blocks, mentions := readDocs(t)
	type use struct{ where, text string }
	var uses []use
	for _, b := range blocks {
		if b.lang != "sh" && b.lang != "console" && b.lang != "" {
			continue
		}
		for _, c := range b.commands() {
			if !strings.HasPrefix(c, "bunkhouse ") && !strings.HasPrefix(c, "sudo bunkhouse ") {
				continue
			}
			where := fmt.Sprintf("%s:%d", b.file, b.line)
			if b.pending != "" {
				t.Logf("%s: pending %s: %s", where, b.pending, c)
				continue
			}
			uses = append(uses, use{where, c})
		}
	}
	for _, m := range mentions {
		where := fmt.Sprintf("%s:%d", m.file, m.line)
		if m.pending != "" {
			t.Logf("%s: pending %s: %s", where, m.pending, m.text)
			continue
		}
		uses = append(uses, use{where, m.text})
	}
	if len(uses) < 100 {
		t.Errorf("only %d commands found in the docs: is the parser reading them?", len(uses))
	}

	// Help as a person sees it in a policy directory, as the reference does,
	// and then, for what that does not list, as on an enrolled machine,
	// where there is no policy: bunkhouse status --host.
	work := t.TempDir()
	t.Setenv("HOME", work)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(work, ".config"))
	t.Chdir(work)
	if err := os.WriteFile("admins.yaml", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	failed := map[use]error{}
	h := helps{}
	for _, u := range uses {
		if err := h.checkCommand(t, u.text); err != nil {
			failed[u] = err
		}
	}
	elsewhere := t.TempDir()
	t.Setenv("HOME", elsewhere)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(elsewhere, ".config"))
	t.Chdir(elsewhere)
	h = helps{}
	for _, u := range uses {
		if failed[u] == nil {
			continue
		}
		if err := h.checkCommand(t, u.text); err != nil {
			t.Errorf("%s: %s: %v", u.where, u.text, failed[u])
		}
	}
}

// docsFixtures are the files the story's person has in their home before
// it starts: people's public keys, an admin key, the entries the machines
// printed, and a .bashrc and a .vimrc.
func docsFixtures(t *testing.T, home string) {
	t.Helper()
	for _, name := range []string{"sarah", "priya", "jlee", "tim-admin", "priya-admin"} {
		sshKey(t, filepath.Join(home, "keys", name))
		data := readFile(t, filepath.Join(home, "keys", name+".pub"))
		writeFile(t, filepath.Join(home, name+".pub"), data)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for name, tags := range docsMachines {
		id := buildtest.Identity(t, name)
		writeFile(t, filepath.Join(home, name+".txt"), fmt.Sprintf(
			"  %s:\n    host_key: %q\n    age_recipient: %s\n    tags: [%s]\n    enrolled_at: %s\n",
			name, id.HostKey(), id.AgeRecipient(), tags, now))
	}
	writeFile(t, filepath.Join(home, ".bashrc"), "# the team's .bashrc\nalias ll='ls -l'\n")
	writeFile(t, filepath.Join(home, ".vimrc"), "set number\n")
}

func TestDocsExamples(t *testing.T) {
	for _, tool := range []string{"git", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	blocks, _ := readDocs(t)
	byPage := map[string][]docBlock{}
	for _, b := range blocks {
		if !b.tested {
			continue
		}
		if b.lang != "sh" {
			t.Errorf("%s:%d: a tested block is ```sh, not ```%s", b.file, b.line, b.lang)
		}
		if !slices.Contains(docsStory, b.file) {
			t.Errorf("%s:%d: a tested block on a page docsStory does not list", b.file, b.line)
		}
		byPage[b.file] = append(byPage[b.file], b)
	}
	for _, page := range docsStory {
		if len(byPage[page]) == 0 {
			t.Errorf("%s: docsStory lists it, and it has no tested block", page)
		}
	}
	if t.Failed() {
		return
	}

	root := t.TempDir()
	home, config := filepath.Join(root, "home"), filepath.Join(root, "config")
	gitconfig := filepath.Join(root, "gitconfig")
	writeFile(t, gitconfig, "[init]\n\tdefaultBranch = main\n")
	for k, v := range map[string]string{
		"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": config, "APPDATA": config,
		"LOCALAPPDATA": filepath.Join(root, "local"), "USER": "tim", "USERNAME": "tim",
		"BUNKHOUSE_ANCHOR": "", "GIT_CONFIG_GLOBAL": gitconfig, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "Tim Brooks", "GIT_AUTHOR_EMAIL": "tim@example.com",
		"GIT_COMMITTER_NAME": "Tim Brooks", "GIT_COMMITTER_EMAIL": "tim@example.com",
		"EDITOR": "", "VISUAL": "", "GITHUB_TOKEN": "", "GH_TOKEN": "",
	} {
		t.Setenv(k, v)
	}
	key := sshKey(t, filepath.Join(home, ".ssh", "id_ed25519"))
	docsFixtures(t, home)
	bunkhouse(t, home, "", "init", "--yes", "--host", "git", "--admin", "tim="+key+".pub", "--key", key,
		"--dir", filepath.Join(home, "bunkhouse-policy"), "--name", "Tim Brooks")

	h := helps{}
	for _, page := range docsStory {
		for _, b := range byPage[page] {
			for _, c := range b.commands() {
				if err := runDocsLine(t, h, home, c); err != nil {
					t.Fatalf("%s:%d: %s\n%v", b.file, b.line, c, err)
				}
			}
		}
	}
}

// runDocsLine runs one line of a tested block in home.
func runDocsLine(t *testing.T, h helps, home, line string) error {
	words, err := splitWords(line)
	if err != nil {
		return err
	}
	stdin := "a value typed for the docs test\n"
	var args []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if p, ok := strings.CutPrefix(w, "~/"); ok {
			w = filepath.Join(home, p)
		}
		if w == "<" && i+1 < len(words) {
			i++
			stdin = readFile(t, filepath.Join(home, strings.TrimPrefix(words[i], "~/")))
			continue
		}
		args = append(args, w)
	}
	t.Chdir(home)
	switch args[0] {
	case "cp":
		if len(args) != 3 {
			return fmt.Errorf("cp takes FROM and TO")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		return os.WriteFile(args[2], data, 0o644)
	case "mkdir":
		if len(args) != 3 || args[1] != "-p" {
			return fmt.Errorf("mkdir takes -p and DIR")
		}
		return os.MkdirAll(args[2], 0o755)
	case "bunkhouse":
	default:
		return fmt.Errorf("a tested block runs bunkhouse, cp and mkdir -p, not %s", args[0])
	}
	path, help, err := h.resolve(t, args[1:])
	if err != nil {
		return err
	}
	if hasOption(help.Stdout+help.Stderr, "yes") && !slices.Contains(args, "--yes") {
		args = append(args, "--yes")
	}
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	if code := program().Run(context.Background(), env, args[1:]); code != cli.ExitOK {
		return fmt.Errorf("bunkhouse %s: exit %d\nstdout:\n%s\nstderr:\n%s", strings.Join(path, " "), code, stdout.String(), stderr.String())
	}
	t.Logf("$ %s\n%s", strings.Join(args, " "), stdout.String())
	return nil
}
