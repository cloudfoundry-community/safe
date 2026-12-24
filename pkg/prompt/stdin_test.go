package prompt

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestStdinHoldsWhatAPromptReadAhead(t *testing.T) {
	SetReader(strings.NewReader("first\nsecond\nthird"))
	t.Cleanup(func() { SetReader(nil) })

	if line, err := ReadLine(); err != nil || line != "first" {
		t.Fatalf("ReadLine = %q, %v", line, err)
	}
	rest, err := io.ReadAll(Stdin())
	if err != nil || string(rest) != "second\nthird" {
		t.Errorf("the rest of standard input = %q, %v, want both other lines", rest, err)
	}
}

// Input left over from a standard input that has been replaced is not part of
// the new one.
func TestStdinFollowsAReplacedStandardInput(t *testing.T) {
	orig := os.Stdin
	t.Cleanup(func() { os.Stdin = orig; SetReader(nil) })
	SetReader(nil)

	for _, input := range []string{"a\nleft over", "b\nrest"} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		if _, err := w.WriteString(input); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		os.Stdin = r

		if line, err := ReadLine(); err != nil || line != input[:1] {
			t.Errorf("ReadLine = %q, %v, want %q", line, err, input[:1])
		}
	}
	if rest, err := io.ReadAll(Stdin()); err != nil || string(rest) != "rest" {
		t.Errorf("Stdin = %q, %v, want rest", rest, err)
	}
}
