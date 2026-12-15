package access_log

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// These tests replay what THREAT-MODEL.md says stops a hostile layout or log line, so removing a control fails here.

func compiledFor(t *testing.T, layout string) *regexp.Regexp {
	t.Helper()
	got, err := (&AccessLogTableFormat{Name: "t", Layout: layout}).GetRegex()
	if err != nil {
		t.Fatalf("GetRegex(%q): %v", layout, err)
	}
	re, err := regexp.Compile(got)
	if err != nil {
		t.Fatalf("compile %q: %v", got, err)
	}
	return re
}

// QuoteMeta: a layout's own punctuation is literal, so it cannot add groups, alternation or quantifiers.
func Test_Controls_LayoutPunctuationIsLiteral(t *testing.T) {
	layout := `(?P<injected>.*)|$remote_addr+[$status]*`
	re := compiledFor(t, layout)

	for _, name := range re.SubexpNames() {
		if name == "injected" {
			t.Fatalf("layout injected a capture group into the regex: %s", re)
		}
	}
	got := map[string]bool{}
	for _, name := range re.SubexpNames() {
		if name != "" {
			got[name] = true
		}
	}
	if len(got) != 2 || !got["remote_addr"] || !got["status"] {
		t.Fatalf("only the layout's tokens may be capture groups, got %v", got)
	}

	// matches the layout's text literally, and nothing the metacharacters would have allowed
	if !re.MatchString(`(?P<injected>.*)|1.2.3.4+[200]*`) {
		t.Errorf("literal layout text did not match: %s", re)
	}
	if re.MatchString(`anything at all`) {
		t.Errorf("regex matched text the layout does not describe: %s", re)
	}
}

// Token allow-list: an unknown token is an error, never a pattern, and its name never becomes a capture group.
func Test_Controls_UnknownTokenIsRefused(t *testing.T) {
	for _, layout := range []string{
		`$remote_addr $not_a_token`,
		`$remote_addr $http_x_injected`,
		`$remote_addr $arg_name`,
	} {
		if got, err := (&AccessLogTableFormat{Name: "t", Layout: layout}).GetRegex(); err == nil {
			t.Errorf("layout %q was accepted, regex %q", layout, got)
		}
	}
}

// Concatenated tokens have no boundary, so they are refused instead of guessed at.
func Test_Controls_ConcatenatedTokensAreRefused(t *testing.T) {
	if got, err := (&AccessLogTableFormat{Name: "t", Layout: `$remote_addr$status`}).GetRegex(); err == nil {
		t.Errorf("concatenated tokens were accepted, regex %q", got)
	}
}

// RE2: a crafted line cannot cause catastrophic matching, and a line that does not match is just not a match.
func Test_Controls_HostileLineMatchesInBoundedTime(t *testing.T) {
	re := compiledFor(t, `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`)

	hostile := []string{
		strings.Repeat(`"`, 200000),
		`1.1.1.1 - - [` + strings.Repeat(`]`, 100000),
		`1.1.1.1 - - [x] "` + strings.Repeat(`a `, 100000) + `" 200 1 "` + strings.Repeat(`\"`, 50000),
		strings.Repeat("1.1.1.1 ", 50000),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, line := range hostile {
			_ = re.MatchString(line)
			_ = re.FindStringSubmatch(line)
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("matching hostile lines did not finish in 30s")
	}
}

// A quote inside a field (what nginx writes as \x22) must not move text into a neighbouring column.
func Test_Controls_EscapedQuoteStaysInItsField(t *testing.T) {
	re := compiledFor(t, `$remote_addr "$http_user_agent"`)
	m := re.FindStringSubmatch(`9.9.9.9 "evil\x22 1.2.3.4 \x22x"`)
	if m == nil {
		t.Fatal("line did not match")
	}
	for i, name := range re.SubexpNames() {
		switch name {
		case "remote_addr":
			if m[i] != "9.9.9.9" {
				t.Errorf("remote_addr = %q, want 9.9.9.9", m[i])
			}
		case "http_user_agent":
			if want := `evil\x22 1.2.3.4 \x22x`; m[i] != want {
				t.Errorf("http_user_agent = %q, want %q", m[i], want)
			}
		}
	}
}
