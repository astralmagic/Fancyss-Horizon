package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test")
	if err := os.WriteFile(path, []byte("input"), 0640); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err = write(path, io.MultiReader(src, strings.NewReader("!"))); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "input!" {
		t.Fatal(string(b), err)
	}
	if err = write(path, io.LimitReader(strings.NewReader(""), 0)); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0640 || st.Size() != 0 {
		t.Fatal(st, err)
	}
	if err = os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if write(path+".link", strings.NewReader("data")) == nil {
		t.Fatal("followed link")
	}
}
