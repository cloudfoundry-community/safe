package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// selfCapabilities asks Vault what the token may do with the data of the
// secret at the literal path. The answer is Vault's own list of capability
// names, as in "create" and "update", or "root", or "deny".
func (v *Vault) selfCapabilities(path string) ([]string, error) {
	mount, err := v.client.MountPath(path)
	if err != nil {
		return nil, err
	}
	version, err := v.client.MountVersion(path)
	if err != nil {
		return nil, err
	}

	//Policies are written against the API path, which on KV v2 has data/
	// between the mount and the secret.
	mount = strings.Trim(mount, "/")
	apiPath := strings.Trim(strings.TrimPrefix(Canonicalize(path), mount), "/")
	if version == 2 {
		apiPath = "data/" + apiPath
	}
	apiPath = mount + "/" + apiPath

	body, err := json.Marshal(map[string][]string{"paths": {apiPath}})
	if err != nil {
		return nil, err
	}
	//Not through v.Curl, which would drop the whole version cache for what is
	// only a question.
	resp, err := v.client.Client.Curl(http.MethodPost, "sys/capabilities-self", nil, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("looking up capabilities on `%s': %s", apiPath, resp.Status)
	}

	var answer struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		return nil, fmt.Errorf("looking up capabilities on `%s': %w", apiPath, err)
	}
	var caps []string
	if err := json.Unmarshal(answer.Data[apiPath], &caps); err != nil {
		return nil, fmt.Errorf("looking up capabilities on `%s': %w", apiPath, err)
	}
	if len(caps) == 0 {
		return nil, fmt.Errorf("looking up capabilities on `%s': Vault named none", apiPath)
	}
	return caps, nil
}

// checkCanReplace returns an error if Vault says the token cannot write
// versions one after another to the literal path once whatever is there has
// been wiped. The first write creates the secret and each later one updates it,
// and a policy can grant either without the other.
//
// It returns nil when the lookup gives no answer. Not every token may ask, and
// one that cannot may still be allowed to write.
func (v *Vault) checkCanReplace(path string, versions uint) error {
	if versions == 0 {
		return nil
	}
	caps, err := v.selfCapabilities(path)
	if err != nil || slices.Contains(caps, "root") {
		return nil
	}

	needed := []string{"create"}
	if versions > 1 {
		needed = append(needed, "update")
	}
	for _, capability := range needed {
		if !slices.Contains(caps, capability) {
			return fmt.Errorf("refusing to replace `%s': the token does not have the \"%s\" capability on it, so its existing versions would be destroyed and nothing written in their place",
				path, capability)
		}
	}
	return nil
}
