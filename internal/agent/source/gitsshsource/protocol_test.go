package gitsshsource

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The transcripts in testdata are real git-upload-pack answering the
// requests beside them, which are what converse sends. Replaying the answer
// checks that converse reads what Git writes, and recording what converse
// sends checks that it sends those requests.

var mainRepo = &Source{repo: Repo{Owner: "acme", Name: "bundles", Branch: "main", Path: "bundle.json"}}

func TestTranscripts(t *testing.T) {
	head := commitOf(t, "3").String()
	for _, v := range []string{"v2", "v0"} {
		t.Run(v, func(t *testing.T) {
			var sent bytes.Buffer
			a, err := mainRepo.converse(bytes.NewReader(testdata(t, v+".response")), &sent, "")
			if err != nil {
				t.Fatal(err)
			}
			if a.notModified || a.commit != head || !bytes.Equal(a.bundle, testdata(t, "bundle3.json")) {
				t.Errorf("answer %v %s, %d bytes", a.notModified, a.commit, len(a.bundle))
			}
			if want := testdata(t, v+".request"); !bytes.Equal(sent.Bytes(), want) {
				t.Errorf("sent\n%q\nwant\n%q", sent.Bytes(), want)
			}

			// The file in a directory, from the same pack.
			copySrc := &Source{repo: Repo{Owner: "acme", Name: "bundles", Branch: "main", Path: "sub/dir/copy.json"}}
			a, err = copySrc.converse(bytes.NewReader(testdata(t, v+".response")), &bytes.Buffer{}, "")
			if err != nil || !bytes.Equal(a.bundle, testdata(t, "copy.json")) {
				t.Errorf("sub/dir/copy.json: %v", err)
			}
		})
	}
}

func TestTranscriptsNotModified(t *testing.T) {
	head := commitOf(t, "3").String()
	for _, v := range []string{"v2", "v0"} {
		t.Run(v, func(t *testing.T) {
			var sent bytes.Buffer
			a, err := mainRepo.converse(bytes.NewReader(testdata(t, v+".response")), &sent, head)
			if err != nil {
				t.Fatal(err)
			}
			if !a.notModified || a.commit != head || a.bundle != nil {
				t.Errorf("answer %+v", a)
			}
			// Version 2 sent ls-refs and no fetch; version 0 sent only a
			// flush, which says it wants nothing.
			want := flushPkt
			if v == "v2" {
				want = string(testdata(t, v+".request"))
				want = want[:strings.Index(want, "0012command=fetch")]
			}
			if sent.String() != want {
				t.Errorf("sent %q, want %q", sent.String(), want)
			}
		})
	}
}

func TestConversationRefused(t *testing.T) {
	v2 := string(testdata(t, "v2.response"))
	caps := v2[:strings.Index(v2, "0000")+4]
	head := commitOf(t, "3").String()
	ref := pktLine(head+" refs/heads/main\n") + flushPkt
	for _, tc := range []struct {
		name, answer, want string
		src                *Source
	}{
		{"nothing", "", "unexpected EOF", mainRepo},
		{"an ERR", pktLine("ERR access denied or repository not exported\n"), "the server says: access denied", mainRepo},
		{"sha256", strings.Replace(caps, "0017object-format=sha1", "0019object-format=sha256", 1), "object format is sha256", mainRepo},
		{"no branch", caps + pktLine(head+" refs/heads/main-old\n") + flushPkt, "no such branch: refs/heads/main", mainRepo},
		{"a bad ref", caps + pktLine("xyz refs/heads/main\n") + flushPkt, "not an object name", mainRepo},
		{"a ref with no name", caps + pktLine(head+"\n") + flushPkt, "a ref line", mainRepo},
		{"no fetch", strings.Replace(caps, "0020fetch=shallow wait-for-done\n", "", 1) + ref, "does not offer fetch", mainRepo},
		{"an unknown section", caps + ref + pktLine("surprise\n"), "a section \"surprise\"", mainRepo},
		{"no pack", caps + ref + pktLine("shallow-info\n") + pktLine("shallow "+head+"\n") + flushPkt, "ends with no pack", mainRepo},
		{"an ERR in a section", caps + ref + pktLine("shallow-info\n") + pktLine("ERR boom\n"), "the server says: boom", mainRepo},
		{"an error on band 3", caps + ref + pktLine("packfile\n") + band(3, "fatal: no\n"), "the server says: fatal: no", mainRepo},
		{"an empty pack", caps + ref + pktLine("packfile\n") + flushPkt, "shorter than a pack", mainRepo},
		{"v0 with no refs", flushPkt, "no such branch", mainRepo},
		{"v0 bad ref", pktLine("xyz HEAD\x00side-band-64k\n") + flushPkt, "not an object name", mainRepo},
		{"v0 delimiter", pktLine(head+" HEAD\x00side-band-64k\n") + delimPkt, "delimiter", mainRepo},
		{"v0 ERR", pktLine("ERR Repository not found\n"), "Repository not found", mainRepo},
		{"v0 no NAK", pktLine(head+" refs/heads/main\x00side-band-64k\n") + flushPkt + pktLine("ACX\n"), "where NAK was expected", mainRepo},
		{"v0 bad shallow", pktLine(head+" refs/heads/main\x00shallow\n") + flushPkt + pktLine("deep "+head+"\n"), "in the shallow update", mainRepo},
		{"v0 sha256", pktLine(head+" refs/heads/main\x00object-format=sha256\n") + flushPkt, "object format is sha256", mainRepo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.src.converse(strings.NewReader(tc.answer), &bytes.Buffer{}, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestV0WithoutSideBand(t *testing.T) {
	// A version 0 server with no side band sends the pack as it is, to
	// the end of the stream. The pack holds the whole history.
	head := commitOf(t, "3").String()
	answer := pktLine(head+" HEAD\x00ofs-delta\n") + pktLine(head+" refs/heads/main\n") + flushPkt +
		pktLine("NAK\n") + string(testdata(t, "history-ofs.pack"))
	var sent bytes.Buffer
	src := &Source{repo: Repo{Owner: "acme", Name: "bundles", Path: "bundle.json"}}
	a, err := src.converse(strings.NewReader(answer), &sent, "")
	if err != nil || !bytes.Equal(a.bundle, testdata(t, "bundle3.json")) {
		t.Fatalf("%v", err)
	}
	if want := pktLine("want "+head+" ofs-delta\n") + flushPkt + pktLine("done\n"); sent.String() != want {
		t.Errorf("sent %q, want %q", sent.String(), want)
	}
}

func TestRepo(t *testing.T) {
	for spec, want := range map[string]Repo{
		"acme/bundles":                        {Owner: "acme", Name: "bundles", Path: "bundle.json"},
		"acme/bundles.git":                    {Owner: "acme", Name: "bundles", Path: "bundle.json"},
		"acme/bundles@main":                   {Owner: "acme", Name: "bundles", Branch: "main", Path: "bundle.json"},
		"Acme-1/b.u_n-d/sub/x.json@release/1": {Owner: "Acme-1", Name: "b.u_n-d", Branch: "release/1", Path: "sub/x.json"},
	} {
		got, err := ParseRepo(spec)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", spec, got, err)
		}
		if back, err := ParseRepo(got.String()); err != nil || back != got {
			t.Errorf("%s: String %s reads back as %+v %v", spec, got, back, err)
		}
	}
	for _, spec := range []string{
		"", "acme", "acme/", "/bundles", "-acme/bundles", "acme/bun'dles", "acme/bun dles", "acme/..", "acme/.",
		"acme/bundles/", "acme/bundles/../x", "acme/bundles/./x", "acme/bundles//x", "acme/bundles@",
		"acme/bundles@-x", "acme/bundles@a..b", "acme/bundles@a/", "acme/bundles@a.lock", "acme/bundles@.a",
		"acme/bundles@a//b", "acme/bundles@a b", "acme/bundles@a@b", "acme/bundles@a/.b", "acme/bundles@a.",
		strings.Repeat("a", 40) + "/b",
	} {
		if r, err := ParseRepo(spec); err == nil {
			t.Errorf("%q read as %+v", spec, r)
		}
	}
}

func TestGitHubHostKeys(t *testing.T) {
	// The fingerprints GitHub lists in "GitHub's SSH key fingerprints".
	want := []string{
		"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
		"SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
		"SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
	}
	keys := GitHubHostKeys()
	if len(keys) != len(want) {
		t.Fatalf("%d keys", len(keys))
	}
	for i, k := range keys {
		if got := ssh.FingerprintSHA256(k); got != want[i] {
			t.Errorf("key %d: %s, want %s", i, got, want[i])
		}
	}
	algs := hostKeyAlgorithms(keys)
	if strings.Join(algs, " ") != "ssh-ed25519 ecdsa-sha2-nistp256 rsa-sha2-512 rsa-sha2-256" {
		t.Errorf("algorithms %v", algs)
	}
	check := pinned(keys)
	for _, k := range keys {
		if err := check("github.com:22", nil, k); err != nil {
			t.Error(err)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewPublicKey(pub)
	if err := check("github.com:22", nil, other); err == nil {
		t.Error("another key accepted")
	}
}
