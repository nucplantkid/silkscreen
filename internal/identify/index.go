package identify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"

	"github.com/nucplantkid/silkscreen/internal/ar"
)

// IndexEntry maps the SHA-256 of one archive member to a known release.
// This is how prebuilt, unversioned vendor libraries get identified: index
// the official SDK release once, then every customer build that links an
// identical member is matched exactly.
type IndexEntry struct {
	SHA256   string `json:"sha256"`
	Member   string `json:"member"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Supplier string `json:"supplier,omitempty"`
	PURL     string `json:"purl,omitempty"`
	CPE      string `json:"cpe,omitempty"`
	License  string `json:"license,omitempty"`
}

// Index is a fingerprint database of known archive members.
type Index struct {
	Entries []IndexEntry `json:"entries"`
	bySHA   map[string][]int
}

// LoadIndex reads an index file. A missing file yields an empty index when
// allowMissing is set (used by "silk index" to create a new file).
func LoadIndex(path string, allowMissing bool) (*Index, error) {
	idx := &Index{}
	if path == "" {
		idx.rebuild()
		return idx, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && allowMissing {
		idx.rebuild()
		return idx, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, idx); err != nil {
		return nil, err
	}
	idx.rebuild()
	return idx, nil
}

func (x *Index) rebuild() {
	x.bySHA = map[string][]int{}
	for i, e := range x.Entries {
		x.bySHA[e.SHA256] = append(x.bySHA[e.SHA256], i)
	}
}

// Lookup returns all entries with this member hash.
func (x *Index) Lookup(sha string) []IndexEntry {
	var out []IndexEntry
	for _, i := range x.bySHA[sha] {
		out = append(out, x.Entries[i])
	}
	return out
}

// AddArchive fingerprints every member of an archive under the given release
// metadata. Already-known (hash, name, version) triples are skipped. It
// returns the number of new entries.
func (x *Index) AddArchive(path string, meta IndexEntry) (int, error) {
	members, err := ar.ReadFile(path)
	if err != nil {
		return 0, err
	}
	added := 0
	for _, m := range members {
		h := SHA256(m.Data)
		dup := false
		for _, e := range x.Lookup(h) {
			if e.Name == meta.Name && e.Version == meta.Version {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		e := meta
		e.SHA256 = h
		e.Member = m.Name
		x.Entries = append(x.Entries, e)
		x.bySHA[h] = append(x.bySHA[h], len(x.Entries)-1)
		added++
	}
	return added, nil
}

// Save writes the index sorted for stable diffs in version control.
func (x *Index) Save(path string) error {
	sort.SliceStable(x.Entries, func(i, j int) bool {
		a, b := x.Entries[i], x.Entries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Member < b.Member
	})
	b, err := json.MarshalIndent(x, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// SHA256 returns the lowercase hex SHA-256 of b.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
