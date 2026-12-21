package importer

import (
	"fmt"
	"io"
	"os"
)

// MaxImportSize bounds the size of import data read from a file or stdin.
const MaxImportSize = 256 << 20

// ReadFromFile reads the content of a file, up to MaxImportSize bytes.
func ReadFromFile(file string) (data []byte, err error) {
	f, err := os.Open(file) // #nosec G304 -- import file path is chosen by the operator on the command line
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return ReadLimited(f)
}

// ReadLimited reads all of r, failing if it exceeds MaxImportSize bytes.
func ReadLimited(r io.Reader) ([]byte, error) {
	return readLimitedN(r, MaxImportSize)
}

func readLimitedN(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("import data is larger than the allowed %d bytes", limit)
	}
	return data, nil
}
