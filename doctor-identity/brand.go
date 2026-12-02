// Package brand renders the shared Doctor terminal identity.
package brand

import (
	_ "embed"
	"fmt"
	"io"
)

//go:embed doctor-default.txt
var doctor string

// Print writes the shared plague doctor artwork with a product-specific label.
func Print(w io.Writer, product, version string) error {
	_, err := fmt.Fprintf(w, "\n%s\n  %s %s\n\n", doctor, product, version)
	return err
}
