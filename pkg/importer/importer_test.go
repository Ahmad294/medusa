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
	cases := map[string]string{
		"top-level scalar":     "SECRETVALUE-hunter2",
		"map as key":           "? {password: SECRETVALUE}\n: x\n",
		"sequence as key":      "? [SECRETVALUE]\n: x\n",
		"backtick short value": "SEC`RET",
		"backtick long value":  "SECRET`VALUE-hunter2-long",
		"truncated JSON":       `{"password": "SECRETVALUE-hunter2"`,
		"tab indentation":      "a:\n\tpassword: SECRETVALUE-hunter2\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Import([]byte(input))
			if err == nil {
				t.Fatal("expected an error")
			}
			t.Logf("error: %s", err)
			for _, leak := range []string{"SECRET", "CRET", "hunter", "SEC"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("import error leaks %q: %s", leak, err)
				}
			}
		})
	}
}

func TestReadLimited(t *testing.T) {
	if _, err := readLimitedN(strings.NewReader("12345"), 5); err != nil {
		t.Fatalf("data at the limit rejected: %v", err)
	}
	if _, err := readLimitedN(strings.NewReader("123456"), 5); err == nil {
		t.Fatal("data over the limit accepted")
	}
}
