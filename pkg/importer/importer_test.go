package importer

import (
	"strings"
	"testing"
)

var testYaml = []byte(`A:
B:
  C:
    D:
      Da: value 1
      Db: 
        DBa: value 1
        DBb: value 2
  E:
    Ea: value 1
    Eb: value 2
`)

// expectedYaml := map[string]map[string]interface{}{
// 	"/A/B/C/D": {
// 		"Da": "Value 1",
// 	},
// 	"/A/B/C/D/Db": {
// 		"DBa": "value 1",
// 		"DBb": "value 2",
// 	},
// 	"/A/B/E": {
// 		"Ea": "value 1",
// 		"Eb": "value 2",
// 	},
// }

func TestImport(t *testing.T) {
	_, err := Import(testYaml)

	if err != nil {
		t.Error("Failed parsing yaml")
	}
}

func TestImportErrorDoesNotLeakValues(t *testing.T) {
	// A scalar at the top level is not a valid import document; the yaml
	// library quotes the value in its error message.
	_, err := Import([]byte("hunter2"))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "hunter") {
		t.Fatalf("import error leaks the value: %q", err)
	}
}
