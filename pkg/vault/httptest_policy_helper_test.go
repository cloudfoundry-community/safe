package vault_test

// Helpers for a token whose policy allows some operations on a path and not
// others: what sys/capabilities-self says about it, and writes that Vault
// refuses.

import (
	"encoding/json"
	"net/http"
)

// setCapabilities makes sys/capabilities-self answer with caps for path, which
// is written as Vault's policies write it, as in "kv2/data/a". Every other path
// is reported as "deny", as a real Vault does for a path no policy mentions.
func (f *fakeVault) setCapabilities(path string, caps ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.capabilities == nil {
		f.capabilities = map[string][]string{}
	}
	f.capabilities[path] = caps
}

// refuseWritesAfter makes data writes to a v2 secret return 403 once n of them
// have been accepted.
func (f *fakeVault) refuseWritesAfter(path string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refusedWrites == nil {
		f.refusedWrites = map[string]int{}
	}
	f.refusedWrites[path] = n
}

// refuseVersionDeletes makes deleting named versions of a v2 secret return 403.
func (f *fakeVault) refuseVersionDeletes(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refusedDeletes == nil {
		f.refusedDeletes = map[string]bool{}
	}
	f.refusedDeletes[path] = true
}

// forbidMetadata makes reading a v2 secret's metadata return 403, while listing
// the folder of the same name still works.
func (f *fakeVault) forbidMetadata(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.forbiddenMetadata == nil {
		f.forbiddenMetadata = map[string]bool{}
	}
	f.forbiddenMetadata[path] = true
}

// handleCapabilitiesSelf answers POST /v1/sys/capabilities-self.
func (f *fakeVault) handleCapabilitiesSelf(w http.ResponseWriter, r *http.Request) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.capabilities == nil {
		jsonErr(w, http.StatusNotFound, "no handler for route")
		return
	}
	var body struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Paths) == 0 {
		jsonErr(w, http.StatusBadRequest, "paths must be supplied")
		return
	}

	//Vault repeats the answer at the top level and under data, and adds the
	// bare "capabilities" list only when a single path was asked about.
	answer := map[string]any{}
	for _, path := range body.Paths {
		caps, ok := f.capabilities[path]
		if !ok {
			caps = []string{"deny"}
		}
		answer[path] = caps
		if len(body.Paths) == 1 {
			answer["capabilities"] = caps
		}
	}
	reply := map[string]any{"data": answer}
	for k, val := range answer {
		reply[k] = val
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}
