package cli

import "os"

// createPrivate creates or empties a file that only its owner can read, for
// content with passwords or personal data. A file that is already there keeps
// its mode when it is opened, so the mode is set as well.
func createPrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
