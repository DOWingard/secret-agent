// Command agentclient is the stand-in "agent" used by the cross-process proof.
// It reads only a base URL and a proxy token from its environment, issues a
// single GET <base>/verify with the token as a bearer credential, and prints the
// response. It never possesses the real key, so searching this process's entire
// surface for the key must come up empty.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	base := os.Getenv("API_BASE")
	token := os.Getenv("API_TOKEN")
	if base == "" || token == "" {
		fmt.Fprintln(os.Stderr, "agentclient: API_BASE and API_TOKEN are required")
		os.Exit(2)
	}
	req, err := http.NewRequest("GET", base+"/verify", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentclient:", err)
		os.Exit(1)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentclient:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("status=%d\n", resp.StatusCode)
	fmt.Printf("body=%s\n", body)
	if resp.StatusCode != 200 {
		os.Exit(1)
	}
}
