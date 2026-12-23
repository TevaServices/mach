package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestParseBareFlags(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		server string
		bare   bool
		fail   bool
	}{
		{[]string{}, "", false, false},
		{[]string{"list"}, "", false, false},
		{[]string{"--server", "mach.example.com"}, "mach.example.com", true, false},
		{[]string{"--server=mach.example.com"}, "mach.example.com", true, false},
		{[]string{"-server", "mach.example.com"}, "mach.example.com", true, false},
		{[]string{"--server"}, "", true, true},
		{[]string{"--server", "x", "extra"}, "", true, true},
	} {
		server, bare, err := parseBareFlags(tc.args)
		if bare != tc.bare || server != tc.server || (err != nil) != tc.fail {
			t.Errorf("parseBareFlags(%v) = (%q, %v, %v), want (%q, %v, fail=%v)",
				tc.args, server, bare, err, tc.server, tc.bare, tc.fail)
		}
	}
}

func TestResolveServerURL(t *testing.T) {
	t.Run("flag wins and gets https", func(t *testing.T) {
		t.Setenv("MACH_SERVER", "env.example.com")
		if got := resolveServerURL("mach.example.com"); got != "https://mach.example.com" {
			t.Errorf("flag server = %q, want https://mach.example.com", got)
		}
	})
	t.Run("environment gets https", func(t *testing.T) {
		t.Setenv("MACH_SERVER", "mach.example.com/")
		if got := resolveServerURL(""); got != "https://mach.example.com" {
			t.Errorf("env server = %q, want https://mach.example.com", got)
		}
	})
	t.Run("prompt takes a bare hostname", func(t *testing.T) {
		t.Setenv("MACH_SERVER", "")
		old := bootStdin
		bootStdin = bufio.NewReader(strings.NewReader("mach.example.com\n"))
		defer func() { bootStdin = old }()
		if got := resolveServerURL(""); got != "https://mach.example.com" {
			t.Errorf("prompted server = %q, want https://mach.example.com", got)
		}
	})
}
