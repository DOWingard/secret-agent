// Command mock-upstream runs the shared mockapi handler as a standalone third-
// party API for demos and manual testing. The real key it accepts and the header
// it expects are read from the environment so the credential never appears on the
// command line.
package main

import (
	"fmt"
	"net/http"
	"os"

	"github.com/derekwingard/secret-agent/internal/mockapi"
)

func main() {
	realKey := os.Getenv("MOCK_REAL_KEY")
	if realKey == "" {
		fmt.Fprintln(os.Stderr, "error: MOCK_REAL_KEY is required")
		os.Exit(1)
	}
	addr := os.Getenv("MOCK_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	headerName := os.Getenv("MOCK_HEADER_NAME")
	if headerName == "" {
		headerName = "Authorization"
	}
	headerTmpl := os.Getenv("MOCK_HEADER_TMPL")
	if headerTmpl == "" {
		headerTmpl = "Bearer %s"
	}

	h := mockapi.Handler(mockapi.Config{RealKey: realKey, HeaderName: headerName, HeaderTmpl: headerTmpl})
	fmt.Fprintf(os.Stderr, "mock-upstream listening on %s (fingerprint %s)\n", addr, mockapi.Fingerprint(realKey))
	if err := http.ListenAndServe(addr, h); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
