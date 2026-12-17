// Command ldapctl manages LDAP users and groups on HPC clusters.
package main

import (
	"os"

	"github.com/jessonzzz/ldapctl/internal/cli"
)

// version is injected by goreleaser through -ldflags "-X main.version=...".
var version = "dev"

func main() {
	cli.Version = version
	os.Exit(cli.Execute())
}
