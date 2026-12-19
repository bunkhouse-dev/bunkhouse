package accountview

// AdminDir holds <account>/ for each active admin account: the verified
// signed content of its dotfiles at each file's path, owned by root and
// readable by the account's own group, so that the account can see and
// restore its signed files without root.
const AdminDir = "/var/lib/bunkhouse/admin-dotfiles"

// ReplacedDir holds the copies the agent kept of an admin account's edits
// before it replaced or removed them: <account>/<policy_serial>/<path>,
// readable by root only. C3, "Replaced edits are kept".
const ReplacedDir = "/var/lib/bunkhouse/admin-dotfiles-replaced"

// DotfilesDir holds TeamDir and OwnDir, and Manifest, which lists the files
// the agent last wrote in them and in AdminDir, readable by root only.
const (
	DotfilesDir = "/var/lib/bunkhouse/dotfiles"
	Manifest    = DotfilesDir + "/manifest.json"
)
