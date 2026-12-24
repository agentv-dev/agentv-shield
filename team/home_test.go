package team

import "testing"

func TestHomeTilde(t *testing.T) {
	home := `C:\Users\Dev.One`
	for in, want := range map[string]string{
		`cp c:\users\dev.one\a C:/Users/Dev.One/b`: `cp ~\a ~/b`, // every mention
		"ȺȺȺȺȺȺȺȺȺȺȺȺ " + home:                     "ȺȺȺȺȺȺȺȺȺȺȺȺ ~",
		`C:\Users\DevXOne\a`:                       `C:\Users\DevXOne\a`,
	} {
		if got := homeTilde(in, home); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
