package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestValid(t *testing.T) {
	for _, s := range []string{"", "网络🌍", "\xef\xbf\xbd", "\xc0\xaf", "\xe4\xbd", "\xff", strings.Repeat("a", 4095) + "测"} {
		if valid(strings.NewReader(s)) != utf8.ValidString(s) {
			t.Fatal("wrong UTF-8 verdict")
		}
	}
}
