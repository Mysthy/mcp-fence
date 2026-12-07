// Command fakeopa imitates `opa eval --format json --stdin-input -d <files> <query>` for
// tests. The first line of the first -d file selects the behaviour ("mode: <name>[ arg]").
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	if len(args) < 6 || args[0] != "eval" || args[1] != "--format" || args[2] != "json" || args[3] != "--stdin-input" {
		fmt.Fprintln(os.Stderr, "unexpected args", args)
		os.Exit(2)
	}
	var files []string
	i := 4
	for ; i+1 < len(args) && args[i] == "-d"; i += 2 {
		files = append(files, args[i+1])
	}
	if len(files) == 0 || i != len(args)-1 {
		fmt.Fprintln(os.Stderr, "bad -d/query layout", args)
		os.Exit(2)
	}
	query := args[i]
	data, err := os.ReadFile(files[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	stdin, _ := io.ReadAll(os.Stdin)
	first, _, _ := strings.Cut(string(data), "\n")
	mode, arg, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(first, "mode:")), " ")

	emit := func(v string) {
		fmt.Printf(`{"result":[{"expressions":[{"value":%s,"text":%q,"location":{"row":1,"col":1}}]}]}`, v, query)
	}
	switch mode {
	case "allow":
		emit(`{"allow":true}`)
	case "bool_true":
		emit(`true`)
	case "bool_false":
		emit(`false`)
	case "deny":
		b, _ := json.Marshal(map[string]any{"allow": false, "reason": arg})
		emit(string(b))
	case "echo": // deny, reporting the input and query back as the reason
		b, _ := json.Marshal(map[string]any{"allow": false, "reason": query + "|" + string(stdin)})
		emit(string(b))
	case "undefined":
		fmt.Print(`{}`)
	case "garbage":
		fmt.Print(`not json`)
	case "string":
		emit(`"yes"`)
	case "noallow":
		emit(`{"reason":"x"}`)
	case "fail":
		fmt.Fprintln(os.Stderr, "policy parse error")
		os.Exit(1)
	case "sleep":
		time.Sleep(10 * time.Second)
		emit(`true`)
	case "huge":
		fmt.Print(`{"result":[{"expressions":[{"value":"`)
		fmt.Print(strings.Repeat("a", 2<<20))
		fmt.Print(`"}]}]}`)
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", mode)
		os.Exit(2)
	}
}
