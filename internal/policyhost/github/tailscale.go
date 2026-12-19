package github

import (
	"bytes"
	"context"
	"errors"
)

// SetTailscaleClient stores a Tailscale OAuth client as the build job's
// secrets, which its tailscale job reads (tailscaleJob), and the tailnet,
// when it is not "", as the build job's variable.
func (h *Host) SetTailscaleClient(ctx context.Context, id, secret, tailnet string) error {
	if err := h.setSecret(ctx, TailscaleClientIDSecret, []byte(id)); err != nil {
		return err
	}
	if err := h.setSecret(ctx, TailscaleClientSecretSecret, []byte(secret)); err != nil {
		return err
	}
	if tailnet == "" {
		return nil
	}
	return h.setVariable(ctx, !h.noEnvironment, TailscaleTailnetVariable, tailnet)
}

// BuildWorkflowCurrent reports whether the build workflow on the default
// branch is the one this bunkhouse writes for the setup.
func (h *Host) BuildWorkflowCurrent(ctx context.Context) (bool, error) {
	have, err := h.file(ctx, h.c.Repo, BuildWorkflow, h.c.Settings.Branch)
	if errors.Is(err, errNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(have, h.Files()[BuildWorkflow]), nil
}
