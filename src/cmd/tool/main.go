// Command tool is the WebAssembly guest. It reads one rehearsal and writes one outcome.
package main

import (
	"encoding/json"
	"os"

	"foresight/src/state"
)

func main() {
	var r state.Rehearsal
	if err := json.NewDecoder(os.Stdin).Decode(&r); err != nil {
		os.Exit(2)
	}
	json.NewEncoder(os.Stdout).Encode(r.Run())
}
