// Quiet streaming validation for Fancyss subscription decoding on HND.
package main

import (
	"bufio"
	"io"
	"os"
	"unicode/utf8"
)

func valid(r io.Reader) bool {
	b := bufio.NewReader(r)
	for {
		ch, n, err := b.ReadRune()
		if err != nil {
			return err == io.EOF
		}
		if ch == utf8.RuneError && n == 1 {
			return false
		}
	}
}

func main() {
	if len(os.Args) > 2 || (len(os.Args) == 2 && os.Args[1] != "-q") || !valid(os.Stdin) {
		os.Exit(1)
	}
}
