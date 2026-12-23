package serverurl

import "testing"

func TestNormalize(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"mach.example.com", "https://mach.example.com"},
		{"  mach.example.com  ", "https://mach.example.com"},
		{"mach.example.com/", "https://mach.example.com"},
		{"https://mach.example.com", "https://mach.example.com"},
		{"https://mach.example.com/", "https://mach.example.com"},
		{"http://127.0.0.1:8099", "http://127.0.0.1:8099"},
		{"http://127.0.0.1:8099/", "http://127.0.0.1:8099"},
		{"127.0.0.1:8099", "https://127.0.0.1:8099"},
		{"", ""},
		{"   ", ""},
	} {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
