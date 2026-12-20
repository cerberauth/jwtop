package cmd

import (
	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/jwtop/findings"
	"github.com/cerberauth/jwtop/jwt/crack"
)

func newCatalogCmd() *cobra.Command {
	engine, err := crack.NewEngine()
	if err != nil {
		panic(err)
	}
	return catalog.NewCommand(catalog.New(name, engine, catalog.Findings(findings.Catalog)...))
}
