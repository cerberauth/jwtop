// Package findings holds the finding types jwtop's checks report, one
// definition file per finding.
package findings

import (
	"embed"

	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed *.yaml
var files embed.FS

// Catalog is the jwtop finding catalog.
var Catalog = checkdef.MustLoadCatalog("findings", files, "*.yaml")
