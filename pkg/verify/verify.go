// Package verify compares the secrets an export file holds with the secrets
// found on a server. It reports paths and key names only, never values.
package verify

import (
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jonasvinther/medusa/pkg/exportfile"
)

// Statuses of a problem.
const (
	Missing   = "MISSING"
	Different = "DIFFERENT"
	Extra     = "EXTRA"
)

// Problem is one path where the server does not match the file. Detail
// names keys or a reason, never a value.
type Problem struct {
	Path   string
	Status string
	Detail string
}

// Report is the result of a comparison.
type Report struct {
	// Checked is the number of secrets in the file.
	Checked int
	// Matched is the number of them found with identical data.
	Matched  int
	Problems []Problem
}

// Count returns the number of problems with status.
func (r Report) Count(status string) int {
	n := 0
	for _, p := range r.Problems {
		if p.Status == status {
			n++
		}
	}
	return n
}

// Input is what to compare. All paths are relative to the mount.
type Input struct {
	// Want maps each secret in the file to its data.
	Want map[string]map[string]interface{}
	// WantAbsent maps secrets the export left out (deleted at the source)
	// to the reason. They must not exist on the server.
	WantAbsent map[string]string
	// Got maps each secret read from the server to its data.
	Got map[string]map[string]interface{}
	// GotSkipped maps secrets on the server without a readable version
	// (deleted or destroyed) to the reason.
	GotSkipped map[string]string
	// CheckExtra reports secrets in Got that the file does not have. Only
	// set it when Got covers exactly what was exported.
	CheckExtra bool
	// WantMeta and GotMeta map secrets to their KV v2 metadata; a secret
	// that is not listed has default metadata. They are compared only
	// with CheckMeta, as legacy files cannot carry metadata.
	WantMeta  map[string]*exportfile.Metadata
	GotMeta   map[string]*exportfile.Metadata
	CheckMeta bool
}

// Compare compares in.Want with in.Got.
func Compare(in Input) Report {
	r := Report{Checked: len(in.Want)}

	for _, p := range sortedKeys(in.Want) {
		got, ok := in.Got[p]
		switch {
		case !ok && in.GotSkipped[p] != "":
			r.Problems = append(r.Problems, Problem{p, Missing, in.GotSkipped[p] + " on the server"})
		case !ok:
			r.Problems = append(r.Problems, Problem{p, Missing, ""})
		default:
			var details []string
			if keys := differentKeys(in.Want[p], got); len(keys) > 0 {
				details = append(details, "keys: "+strings.Join(keys, ", "))
			}
			if in.CheckMeta {
				if fields := exportfile.MetadataDiff(in.WantMeta[p], in.GotMeta[p]); len(fields) > 0 {
					details = append(details, "metadata: "+strings.Join(fields, ", "))
				}
			}
			if len(details) > 0 {
				r.Problems = append(r.Problems, Problem{p, Different, strings.Join(details, "; ")})
			} else {
				r.Matched++
			}
		}
	}

	for _, p := range sortedKeys(in.WantAbsent) {
		if _, ok := in.Got[p]; ok {
			r.Problems = append(r.Problems, Problem{p, Extra, "left out by the export (" + in.WantAbsent[p] + ") but present on the server"})
		}
	}

	if in.CheckExtra {
		for _, p := range sortedKeys(in.Got) {
			_, inFile := in.Want[p]
			_, absent := in.WantAbsent[p]
			if !inFile && !absent {
				r.Problems = append(r.Problems, Problem{p, Extra, ""})
			}
		}
	}

	sort.SliceStable(r.Problems, func(i, j int) bool { return r.Problems[i].Path < r.Problems[j].Path })
	return r
}

// differentKeys returns the sorted names of keys that are missing on one
// side or have different values.
func differentKeys(want, got map[string]interface{}) []string {
	var keys []string
	for k, w := range want {
		g, ok := got[k]
		if !ok || !Equal(w, g) {
			keys = append(keys, k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// Equal reports whether two decoded JSON values are equal. Numbers are
// compared by value, so 1.0 equals 1 and 1e3 equals 1000, whatever Go type
// holds them.
func Equal(a, b interface{}) bool {
	if sa, ok := numberText(a); ok {
		sb, ok := numberText(b)
		if !ok {
			return false
		}
		if sa == sb {
			return true
		}
		ra, okA := exact(sa)
		rb, okB := exact(sb)
		return okA && okB && ra.Cmp(rb) == 0
	}
	switch av := a.(type) {
	case map[string]interface{}:
		bv, ok := b.(map[string]interface{})
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			w, ok := bv[k]
			if !ok || !Equal(v, w) {
				return false
			}
		}
		return true
	case []interface{}:
		bv, ok := b.([]interface{})
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !Equal(av[i], bv[i]) {
				return false
			}
		}
		return true
	default:
		if _, ok := numberText(b); ok {
			return false
		}
		return reflect.DeepEqual(a, b)
	}
}

// numberText returns the text of v if it is a number.
func numberText(v interface{}) (string, bool) {
	switch n := v.(type) {
	case json.Number:
		return n.String(), true
	case float64:
		return strconv.FormatFloat(n, 'g', -1, 64), true
	case float32:
		return strconv.FormatFloat(float64(n), 'g', -1, 32), true
	case int:
		return strconv.Itoa(n), true
	case int64:
		return strconv.FormatInt(n, 10), true
	case uint64:
		return strconv.FormatUint(n, 10), true
	default:
		return "", false
	}
}

// maxExponent bounds the exponents compared by value. An exact rational for
// 1e999999999 would need gigabytes; such numbers are compared as text.
const maxExponent = 1000

var exponent = regexp.MustCompile(`[eE]([+-]?[0-9]+)$`)

// exact returns the number in s as an exact rational.
func exact(s string) (*big.Rat, bool) {
	if len(s) > 1000 {
		return nil, false
	}
	if m := exponent.FindStringSubmatch(s); m != nil {
		e, err := strconv.Atoi(m[1])
		// Beyond the limit, numbers are compared as text.
		if err != nil || e > maxExponent || e < -maxExponent {
			return nil, false
		}
	}
	return new(big.Rat).SetString(s)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Summary is a one-line summary of the report.
func (r Report) Summary() string {
	return fmt.Sprintf("%d secret(s) checked: %d matched, %d missing, %d different, %d extra",
		r.Checked, r.Matched, r.Count(Missing), r.Count(Different), r.Count(Extra))
}
