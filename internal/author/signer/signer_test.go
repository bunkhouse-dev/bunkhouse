package signer_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/author/signer"
)

func TestUnarmor(t *testing.T) {
	good := "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\nAAAA\n-----END SSH SIGNATURE-----\n"
	blob, err := signer.Unarmor([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	// C2: "the content between the armor lines with the line breaks
	// removed": U1NIU0lHAAAA is "SSHSIG" and three zero bytes.
	if string(blob) != "SSHSIG\x00\x00\x00" {
		t.Errorf("blob %q", blob)
	}
	for name, text := range map[string]string{
		"no armor":             "U1NIU0lHAAAA\n",
		"no end":               "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAA\n",
		"text before":          "hello\n" + good,
		"text after":           good + "hello\n",
		"not base64":           strings.Replace(good, "AAAA", "AA!A", 1),
		"not an SSHSIG blob":   strings.Replace(good, "U1NIU0lH", "AAAAAAAA", 1),
		"nothing between them": "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := signer.Unarmor([]byte(text)); !errors.Is(err, signer.ErrArmor) {
				t.Errorf("Unarmor: %v, want ErrArmor", err)
			}
		})
	}
}

func TestParseKeyLine(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"
	k, comment, err := signer.ParseKeyLine(key + " tim@laptop\n")
	if err != nil || k.String() != key || comment != "tim@laptop" {
		t.Errorf("ParseKeyLine: %v, %q, %v", k, comment, err)
	}
	for _, line := range []string{"ssh-ed25519", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ", "ssh-ed25519 AAAA"} {
		if _, _, err := signer.ParseKeyLine(line); err == nil {
			t.Errorf("ParseKeyLine(%q) accepted it", line)
		}
	}
}
