package plaintext

import "testing"

func TestVisibleNotation(t *testing.T) {
	for text, want := range map[string]string{
		"Grüße, ça va? ~":      "Grüße, ça va? ~",
		"a\x1b[2Jb":            "a<U+001B>[2Jb",
		"a\rb\bc\nd\te":        "a<U+000D>b<U+0008>c<U+000A>d<U+0009>e",
		"a\u202eb\u200bc":      "a<U+202E>b<U+200B>c",
		"soft\u00adhyphen":     "soft<U+00AD>hyphen",
		"c1\u009b2J\u00a0x":    "c1<U+009B>2J<U+00A0>x",
		"bad\xffbyte":          "bad<0xFF>byte",
		"real\ufffdcharacter":  "real<U+FFFD>character",
		"dash\u2014\U0001f600": "dash<U+2014><U+1F600>",
	} {
		if got := Visible(text); got != want {
			t.Errorf("Visible(%q)\n got %s\nwant %s", text, got, want)
		}
	}
}
