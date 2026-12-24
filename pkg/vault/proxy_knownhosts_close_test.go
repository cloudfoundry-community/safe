package vault

// A failed close is the last chance to hear that a line never reached the
// disk, and a file that is not closed never gets that chance.

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func openFiles(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Skipf("cannot list open files here: %v", err)
	}
	return len(entries)
}

func TestWriteKnownHostsClosesTheFile(t *testing.T) {
	//The collector closes files nobody holds any more, which would hide the
	// ones left open.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatalf("create the file: %v", err)
	}
	key := makeEd25519PublicKey(t)

	const writes = 50
	before := openFiles(t)
	captureStderr(t, func() {
		for range writes {
			if err := writeKnownHosts(path, "host.example.com:22", key); err != nil {
				t.Errorf("write: %v", err)
			}
		}
	})
	if after := openFiles(t); after-before >= writes/2 {
		t.Errorf("%d writes left %d more files open than before", writes, after-before)
	}
}
