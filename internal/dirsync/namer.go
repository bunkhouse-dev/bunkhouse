package dirsync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"sync"
	"time"

	"bunkhouse.io/internal/policy/usernames"
)

// The limits of C1, "usernames.go": "The child has 2 seconds for loading the
// file and all its attempts, and a limit of 1.5 GB on the memory it
// allocates (its data limit)."
const (
	ChildTime   = 2 * time.Second
	ChildMemory = 1536 << 20
)

// ChildFlag is the argument that makes `bunkhouse sync` the child that runs
// the username function.
const ChildFlag = "--username-child"

// The framing between the sync job and the child, one JSON object per line.
// The job writes the source first, then one request per attempt; the child
// answers each request with one reply.
type (
	childSource struct {
		Source []byte `json:"source"`
	}
	childRequest struct {
		Email      string `json:"email"`
		GivenName  string `json:"given_name"`
		FamilyName string `json:"family_name"`
		Attempt    int    `json:"attempt"`
	}
	childReply struct {
		Name  string `json:"name,omitempty"`
		Error string `json:"error,omitempty"`
	}
)

// ProcessNamer runs the username function in a child process: C1, "The
// function runs in a child process of the sync job, one child per person to
// allocate. The child has an empty environment and no file descriptors
// beyond its three standard pipes." The child is Path with Args, normally
// the bunkhouse program with `sync --username-child`.
type ProcessNamer struct {
	Path string
	Args []string
}

// Start starts the child for one person and gives it the source.
func (n ProcessNamer) Start(ctx context.Context, source []byte) (NameSession, error) {
	ctx, cancel := context.WithTimeout(ctx, ChildTime)
	cmd := exec.CommandContext(ctx, n.Path, n.Args...)
	// An empty environment: not nil, which would mean the job's own.
	cmd.Env = []string{}
	cmd.Dir = "/"
	// Standard error is a pipe too, read into a short buffer for messages.
	stderr := &limited{max: 4096}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	s := &processSession{cmd: cmd, cancel: cancel, ctx: ctx, in: stdin, out: bufio.NewReader(stdout), stderr: stderr}
	if err := json.NewEncoder(stdin).Encode(childSource{Source: source}); err != nil {
		s.Close()
		return nil, s.failure(err)
	}
	return s, nil
}

type processSession struct {
	cmd    *exec.Cmd
	ctx    context.Context
	cancel context.CancelFunc
	in     io.WriteCloser
	out    *bufio.Reader
	stderr *limited
	closed bool
}

func (s *processSession) Name(email, givenName, familyName string, attempt int) (string, error) {
	req := childRequest{Email: email, GivenName: givenName, FamilyName: familyName, Attempt: attempt}
	if err := json.NewEncoder(s.in).Encode(req); err != nil {
		return "", s.failure(err)
	}
	line, err := s.out.ReadBytes('\n')
	if err != nil {
		return "", s.failure(err)
	}
	var reply childReply
	if err := json.Unmarshal(line, &reply); err != nil {
		return "", fmt.Errorf("the child's reply is not readable: %w", err)
	}
	if reply.Error != "" {
		return "", errors.New(reply.Error)
	}
	return reply.Name, nil
}

// failure says why the child stopped answering: the time limit, or how it
// ended.
func (s *processSession) failure(err error) error {
	if errors.Is(s.ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("the username function took more than %s", ChildTime)
	}
	s.Close()
	if msg := bytes.TrimSpace(s.stderr.bytes()); len(msg) > 0 {
		return fmt.Errorf("the username function's process ended: %s", msg)
	}
	if s.cmd.ProcessState != nil && !s.cmd.ProcessState.Success() {
		return fmt.Errorf("the username function's process ended: %s", s.cmd.ProcessState)
	}
	return fmt.Errorf("the username function's process ended: %w", err)
}

// Env is the child's environment, which is empty.
func (s *processSession) Env() []string { return s.cmd.Env }

func (s *processSession) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.in.Close()
	err := s.cmd.Wait()
	s.cancel()
	return err
}

// limited keeps the first max bytes written to it.
type limited struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (l *limited) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.max - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (l *limited) bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.buf.Bytes())
}

// IsChild reports whether the program was started as the child, by the
// last of its arguments.
func IsChild(args []string) bool {
	return len(args) > 0 && (args[len(args)-1] == ChildFlag || args[len(args)-1] == childLimitedFlag)
}

// childLimitedFlag marks the child once it runs under its limit.
const childLimitedFlag = "--username-child-limited"

// ChildMain is the child's side; args are the program's own arguments. The
// child sets its data limit and then runs itself again under it, in the
// same process with the same three pipes and an empty environment: Go sizes
// its memory at start, so the limit comes first. Then it reads the source
// and the requests from in and writes a reply to out for each. A file that
// does not compile, and a call that fails, are replies with an error. It
// returns the exit code.
func ChildMain(args []string, in io.Reader, out io.Writer) int {
	if len(args) > 0 && args[len(args)-1] == ChildFlag {
		next := append(slices.Clone(args[:len(args)-1]), childLimitedFlag)
		err := limitAndExec(ChildMemory, next)
		// limitAndExec returns only when it failed.
		fmt.Fprintf(out, "%s\n", mustJSON(childReply{Error: "the child could not start under its memory limit: " + err.Error()}))
		return 1
	}
	dec := json.NewDecoder(bufio.NewReader(in))
	var src childSource
	if err := dec.Decode(&src); err != nil {
		return 1
	}
	prog, compileErr := usernames.Compile(src.Source)
	enc := json.NewEncoder(out)
	for {
		var req childRequest
		if err := dec.Decode(&req); err != nil {
			return 0
		}
		var reply childReply
		switch {
		case compileErr != nil:
			reply.Error = "usernames.go does not compile: " + compileErr.Error()
		default:
			name, err := prog.Username(req.Email, req.GivenName, req.FamilyName, req.Attempt)
			if err != nil {
				reply.Error = err.Error()
			} else {
				reply.Name = name
			}
		}
		if err := enc.Encode(reply); err != nil {
			return 1
		}
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// InProcess runs the username function in this process, with the
// interpreter's own limits only. Tests use it; the sync job uses
// ProcessNamer.
type InProcess struct{}

func (InProcess) Start(_ context.Context, source []byte) (NameSession, error) {
	p, err := usernames.Compile(source)
	if err != nil {
		return nil, err
	}
	return inProcess{p}, nil
}

type inProcess struct{ p *usernames.Program }

func (s inProcess) Name(email, givenName, familyName string, attempt int) (string, error) {
	return s.p.Username(email, givenName, familyName, attempt)
}

func (inProcess) Close() error { return nil }
