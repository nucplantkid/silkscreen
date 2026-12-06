package manifest

import "testing"

func TestGlob(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"**/libacme_hal.a", "libacme_hal.a", true},
		{"**/libacme_hal.a", "../vendor/acme/libacme_hal.a", true},
		{"**/libacme_hal.a", "../vendor/acme/libacme_hal.a.bak", false},
		{"third_party/mbedtls/**", "third_party/mbedtls/library/sha256.o", true},
		{"third_party/mbedtls/**", "third_party/mbedtls2/x.o", false},
		{"build/*.o", "build/main.o", true},
		{"build/*.o", "build/sub/main.o", false},
		{`C:\sdk\**`, `C:/sdk/lib/libx.a`, true},
	}
	for _, c := range cases {
		re, err := GlobToRegexp(c.glob)
		if err != nil {
			t.Fatal(err)
		}
		if got := re.MatchString(Normalize(c.path)); got != c.want {
			t.Errorf("%q vs %q: got %v want %v (re %s)", c.glob, c.path, got, c.want, re)
		}
	}
}
