package clientip

import (
	"net/http/httptest"
	"testing"
)

func TestResolverIP(t *testing.T) {
	tests := []struct {
		name string
		hops int
		xff  []string
		want string
	}{
		{"no hops ignores header", 0, []string{"6.6.6.6"}, "10.0.0.9"},
		{"one hop", 1, []string{"6.6.6.6, 1.2.3.4"}, "1.2.3.4"},
		{"two hops skips spoofed prefix", 2, []string{"6.6.6.6, 1.2.3.4, 172.64.0.1"}, "1.2.3.4"},
		{"two hops across header lines", 2, []string{"1.2.3.4", "172.64.0.1"}, "1.2.3.4"},
		{"too few entries falls back", 2, []string{"1.2.3.4"}, "10.0.0.9"},
		{"garbage falls back", 1, []string{"not-an-ip"}, "10.0.0.9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = "10.0.0.9:443"
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := (Resolver{Hops: tt.hops}).IP(r).String(); got != tt.want {
				t.Fatalf("IP() = %s, want %s", got, tt.want)
			}
		})
	}
}
