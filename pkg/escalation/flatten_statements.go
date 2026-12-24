package escalation

import "github.com/praetorian-inc/aurelian/pkg/types"

// FlattenStatements converts AWS PolicyStatements into the form of the solver model.
func FlattenStatements(stmts *types.PolicyStatementList) []PolicyStatement {
	return flattenStatements(stmts, "")
}
