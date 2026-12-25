package detectors

import (
	"testing"

	"minesweep/filesystem"
)

func TestJSONPasswordSkipsInterpolationReferences(t *testing.T) {
	d := JSONPasswordDetector{}
	cases := []struct {
		name string
		src  string
		want int
	}{
		{name: "dollar brace", src: `{"password":"${DB_PASSWORD}"}`, want: 0},
		{name: "mustache", src: `{"pwd":"{{ vault_password }}"}`, want: 0},
		{name: "windows env", src: `{"password":"%DB_PASSWORD%"}`, want: 0},
		{name: "dollar var", src: `{"password":"$DB_PASSWORD"}`, want: 0},
		{name: "literal with punctuation", src: `{"password":"p@ss word!123"}`, want: 1},
		{name: "literal with spaces", src: `{"password":"correct horse battery staple"}`, want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &filesystem.File{Path: "config.json", Content: []byte(tc.src)}
			got := d.Detect(f)
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}
