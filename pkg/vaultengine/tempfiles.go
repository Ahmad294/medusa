package vaultengine

import (
	"os"
	"sync"
)

// pendingTempFiles holds the temporary files WriteToFile has created but not
// yet renamed into place. They contain plaintext secrets.
var pendingTempFiles = struct {
	sync.Mutex
	names map[string]struct{}
}{names: map[string]struct{}{}}

func trackTempFile(name string) {
	pendingTempFiles.Lock()
	defer pendingTempFiles.Unlock()
	pendingTempFiles.names[name] = struct{}{}
}

func untrackTempFile(name string) {
	pendingTempFiles.Lock()
	defer pendingTempFiles.Unlock()
	delete(pendingTempFiles.names, name)
}

// RemovePendingTempFiles deletes temporary output files that have not been
// moved into place yet. Call it before exiting on an interrupt, so no
// plaintext secrets are left behind in the output directory.
func RemovePendingTempFiles() {
	pendingTempFiles.Lock()
	defer pendingTempFiles.Unlock()
	for name := range pendingTempFiles.names {
		_ = os.Remove(name) // best effort: the process is exiting
		delete(pendingTempFiles.names, name)
	}
}
