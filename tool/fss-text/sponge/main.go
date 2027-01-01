// Minimal sponge for Fancyss in-place configuration pipelines on HND.
// Never truncate the source until the pipeline has finished reading it.
package main

import (
	"io"
	"os"
	"path/filepath"
)

func write(path string, input io.Reader) error {
	mode := os.FileMode(0600)
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return os.ErrInvalid
		}
		mode = st.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sponge-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, input)
	if err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func main() {
	if len(os.Args) != 2 || write(os.Args[1], os.Stdin) != nil {
		os.Exit(1)
	}
}
