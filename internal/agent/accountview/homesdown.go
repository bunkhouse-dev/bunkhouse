package accountview

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// HomesDownFile is the agent's word that the server of the host's homes
// mount does not answer (C3, "Shared homes"). It is there only while the
// server does not answer: the homes mount's unit does not start while it
// is, so that opening a home fails at once and a login gets its session,
// and the session hook reads it to tell the person why their home is
// missing. It is owned by root and readable by every account.
const HomesDownFile = "/run/bunkhouse/homes-down"

// MaxHomesDown is the largest HomesDownFile read.
const MaxHomesDown = 4096

// HomesDown is what HomesDownFile holds: the homes mount at Path, from
// Server, whose server has not answered since Since.
type HomesDown struct {
	Path   string    `json:"path"`
	Server string    `json:"server"`
	Since  time.Time `json:"since"`
}

// Marshal is d as HomesDownFile holds it.
func (d HomesDown) Marshal() []byte {
	b, _ := json.Marshal(d)
	return append(b, '\n')
}

// ParseHomesDown reads what HomesDownFile holds.
func ParseHomesDown(b []byte) (HomesDown, error) {
	var d HomesDown
	if err := json.Unmarshal(b, &d); err != nil {
		return HomesDown{}, err
	}
	if !strings.HasPrefix(d.Path, "/") || d.Server == "" {
		return HomesDown{}, errors.New("accountview: no homes mount named")
	}
	return d, nil
}

// Holds reports whether home is in the homes mount d names.
func (d HomesDown) Holds(home string) bool {
	return strings.HasPrefix(home, strings.TrimSuffix(d.Path, "/")+"/")
}
