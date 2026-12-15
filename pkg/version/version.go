// Package version holds the project identity: the release version and this
// fork's repository. Both are overridable at build time, which is how a fork is
// repointed for publishing:
//
//	go build -ldflags "-X meshgate/pkg/version.Version=1.0.0 \
//	                   -X meshgate/pkg/version.RepoSlug=you/meshgate"
//
// This package imports nothing, so every other package can depend on it.
package version

// Version is the release version.
var Version = "2.3.0"

// RepoSlug is this fork's GitHub owner/repo. The install URL, the update check,
// the self-update script and the sponsor manifest all derive from it.
var RepoSlug = "Homiiix/meshgate"

// RepoURL is the project's home page.
var RepoURL = "https://github.com/" + RepoSlug

// Telegram is the project link shown in the CLI and the web panel. A fork sets
// its own channel here; by default it points at the repository.
var Telegram = RepoURL
