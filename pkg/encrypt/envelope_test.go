package encrypt

import "testing"

func TestIsEnvelope(t *testing.T) {
	if !IsEnvelope(encryptTestFile(t)) {
		t.Fatal("an encrypted export is not recognised")
	}
	for name, data := range map[string]string{
		"v2 file":      "medusa_export: 2\nsecrets: []\n",
		"v2 json":      `{"medusa_export":2,"secrets":[]}`,
		"legacy":       "A:\n  k: v\n",
		"invalid json": `{"format":`,
		"other format": `{"format":"other"}`,
	} {
		if IsEnvelope([]byte(data)) {
			t.Fatalf("%s taken for an encrypted export", name)
		}
	}
}
