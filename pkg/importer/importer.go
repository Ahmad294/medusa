package importer

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"

	"github.com/jonasvinther/medusa/pkg/exportfile"
	"gopkg.in/yaml.v2"
)

// RawYaml is a interface for arbitrary data
type RawYaml map[interface{}]interface{}

// ParsedYaml is a map for the parsed data
// The format will be: map["path/to/secret"]["secret_key"]=interface{}
type ParsedYaml map[string]map[string]interface{}

// Plan is what an import file asks to write.
type Plan struct {
	// Legacy is true for an unversioned nested export. Its secrets must be
	// written with the legacy "json-object" handling.
	Legacy bool
	// Secrets maps a path below the import prefix to the secret's data.
	Secrets map[string]map[string]interface{}
	// Metadata maps a path in Secrets to its KV v2 metadata, for secrets
	// that have any. Legacy files have none.
	Metadata map[string]*exportfile.Metadata
	// Skipped lists secrets the export left out, such as deleted ones.
	Skipped []exportfile.Skipped
	// Root is the exported path below the mount, if the file says
	// (HasRoot); legacy files do not.
	Root    string
	HasRoot bool
}

// Parse reads an export file: the current versioned format, or a legacy
// nested file as written by earlier Medusa versions.
func Parse(data []byte) (*Plan, error) {
	doc, err := exportfile.Unmarshal(data)
	if errors.Is(err, exportfile.ErrNotVersioned) {
		legacy, err := Import(data)
		if err != nil {
			return nil, err
		}
		return &Plan{Legacy: true, Secrets: legacy}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("invalid export file: %w", err)
	}

	plan := &Plan{
		Secrets:  make(map[string]map[string]interface{}, len(doc.Secrets)),
		Metadata: map[string]*exportfile.Metadata{},
		Skipped:  doc.Skipped,
		Root:     doc.Root,
		HasRoot:  doc.HasRoot,
	}
	for _, s := range doc.Secrets {
		plan.Secrets[s.Path] = s.Data
		if s.Metadata != nil {
			plan.Metadata[s.Path] = s.Metadata
		}
	}
	return plan, nil
}

// Import parses a legacy nested export into a map from path to data.
// The go yaml library is able to handle both yaml and json
func Import(byteValue []byte) (parsedYaml ParsedYaml, err error) {
	// Create objects for the the two data types
	// that are needed in order to pass the yaml data
	parsedYaml = make(ParsedYaml)
	rawYaml := make(RawYaml)

	err = yaml.Unmarshal(byteValue, &rawYaml)
	if err != nil {
		return nil, redactYAMLError(err)
	}

	// A versioned file that the strict reader could not parse must not be
	// read as a nested legacy file: "medusa_export" would become a secret.
	if _, versioned := rawYaml["medusa_export"]; versioned {
		return nil, errors.New("invalid export file: it has a format version but is not valid (details withheld: they may contain secret values)")
	}

	// Parse the yaml data using a recursive loop
	parseYaml(rawYaml, &parsedYaml, "")

	return parsedYaml, nil
}

// yamlLine extracts the line number from a yaml parse error.
var yamlLine = regexp.MustCompile(`line (\d+)`)

// redactYAMLError replaces a yaml parse error with a message that keeps only
// the line number. The import data contains secrets and the yaml library
// quotes parts of it in many different formats (backtick excerpts, Go
// syntax dumps of maps and lists), so an allow-list is the only safe option.
func redactYAMLError(err error) error {
	if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
		return fmt.Errorf("invalid YAML/JSON import data near line %s (details withheld: they may contain secret values)", m[1])
	}
	return errors.New("invalid YAML/JSON import data (details withheld: they may contain secret values)")
}

func parseYaml(rawYaml RawYaml, parsedYaml *ParsedYaml, path string) {
	for key, value := range rawYaml {
		// Handle nil values in the yaml data
		if value == nil {
			value = ""
		}

		// Check if the given object is of the same type as the RawYaml data type
		// If true - We know that we have not reached the last element of the structure yet
		if reflect.TypeOf(value).String() == reflect.TypeOf(make(RawYaml)).String() {
			tmpPath := fmt.Sprintf("%s/%s", path, key)
			parseYaml(value.(RawYaml), parsedYaml, tmpPath)
		} else {
			// Check if the key exists in the data structure
			// If it doesn't we create it
			if _, exist := (*parsedYaml)[path]; !exist {
				(*parsedYaml)[path] = make(map[string]interface{})
			}

			// Append the value to the parsed data structure using it's absolute path
			(*parsedYaml)[path][fmt.Sprintf("%v", key)] = value
		}
	}
}
