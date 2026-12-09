// Command interop-summary prints a compact result table for the
// interoperability matrix from a `go test -json` stream on stdin. The JSON
// stream itself is the machine-readable CI artifact.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type event struct {
	Action  string
	Package string
	Test    string
	Output  string
}

func main() {
	results := map[string]string{}
	var notes []string
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for scanner.Scan() {
		var ev event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil || ev.Test == "" {
			continue
		}
		switch ev.Action {
		case "pass", "fail", "skip":
			results[ev.Test] = strings.ToUpper(ev.Action)
		case "output":
			if line := strings.TrimSpace(ev.Output); strings.Contains(line, "interop client:") || strings.Contains(line, "shared storage:") {
				notes = append(notes, line[strings.Index(line, ": ")+2:])
			}
		}
	}
	names := make([]string, 0, len(results))
	for name := range results {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("%-4s  %s\n", results[name], name)
	}
	seen := map[string]bool{}
	for _, n := range notes {
		if !seen[n] {
			seen[n] = true
			fmt.Println("note:", n)
		}
	}
}
