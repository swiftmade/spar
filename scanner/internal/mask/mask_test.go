package mask

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"
)

// Obviously fake, and put together here so that no scanner takes them for real ones.
var (
	fakeToken = "gh" + "p_" + strings.Repeat("Fake0", 8)
	pemBegin  = "-----BEGIN RSA PRIVATE" + " KEY-----"
	pemEnd    = "-----END RSA PRIVATE" + " KEY-----"
)

type maskCase struct {
	name, in, want string
}

func run(t *testing.T, f func([]byte, int) string, cases []maskCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := f([]byte(c.in), 1000); got != c.want {
				t.Errorf("\n in: %q\ngot: %q\nwant: %q", c.in, got, c.want)
			}
		})
	}
}

func TestEnv(t *testing.T) {
	run(t, Env, []maskCase{
		{"plain values", "APP_NAME=shop\nDB_PASSWORD=fake1", "APP_NAME=••• DB_PASSWORD=•••"},
		{"empty values stay empty", "DB_PASSWORD=\nA=x", "DB_PASSWORD= A=•••"},
		{"CRLF", "A=fake1\r\nB=fake2\r\n", "A=•••  B=•••  "},
		{"CR only", "A=fake1\rB=fake2", "A=••• B=•••"},
		{"quotes, with what follows them", "A=\"fake 1\" # fake2\nB='fake#3'fake4\nC=`fake5`", "A=••• B=••• C=•••"},
		{"an escaped quote does not end the value", "A=\"fa\\\"\nKE=x\"\nB=1", "A=••• ••• B=•••"},
		{"export", "export A=fake1\n  export  B = fake2", "export A=•••   export  B = •••"},
		{"yaml style", "A: fake1", "A: •••"},
		{"lower case and dots", "db.password=fake1", "db.password=•••"},
		{"commented-out secrets", "# DB_PASSWORD=fake1\n#A=fake2\n# the old one was fake3", "# DB_PASSWORD=••• #A=••• •••"},
		{"a quoted value over several lines", "A=\"fake1\nfake2=fake3\nfake4\"\nB=fake5", "A=••• ••• ••• B=•••"},
		{"an unquoted private key", "KEY=" + pemBegin + "\nFakeFake\nFakeQAB=\n" + pemEnd + "\nB=fake1", "KEY=••• ••• ••• ••• B=•••"},
		{"a quoted private key", "KEY=\"" + pemBegin + "\nFakeQAB=\n" + pemEnd + "\"\nB=fake1", "KEY=••• ••• ••• B=•••"},
		{"a private key cut off by the size limit", "KEY=\"" + pemBegin + "\nFakeQAB=\nFake", "KEY=••• ••• •••"},
		{"lines that are not assignments", "A=1\nfake1\n", "A=••• ••• "},
		{"a base64 line is not a key", "A=1\nFakeFake0FakeFake1Fake=", "A=••• •••"},
	})
}

func TestGitConfig(t *testing.T) {
	run(t, GitConfig, []maskCase{
		{
			"keeps the structure",
			"[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://git.example.com/acme/shop.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*",
			"[core]  repositoryformatversion = 0  bare = false [remote \"origin\"]  url = https://git.example.com/acme/shop.git  fetch = +refs/heads/*:refs/remotes/origin/*",
		},
		{"user and token", "url = https://bot:" + fakeToken + "@git.example.com/a.git", "url = https://•••@git.example.com/a.git"},
		{"token alone", "url = https://fake1@git.example.com/a.git", "url = https://•••@git.example.com/a.git"},
		{"a password with @ and /", "url = https://bot:fa@ke/1@git.example.com/a.git", "url = https://•••@git.example.com/a.git"},
		{"a token in the query", "url = https://git.example.com/a.git?private_token=fake1", "url = https://git.example.com/a.git?private_token=•••"},
		{"ssh users are not secret", "url = ssh://git@git.example.com/a.git\nurl = git@git.example.com:a.git", "url = ssh://git@git.example.com/a.git url = git@git.example.com:a.git"},
		{"extraheader", "[http \"https://git.example.com/\"]\n\textraheader = AUTHORIZATION: basic ZmFrZTE=", "[http \"https://git.example.com/\"]  extraheader = •••"},
		{"credentials in a section name", "[url \"https://bot:fake1@git.example.com/\"]\n\tinsteadOf = https://git.example.com/", "[url \"https://•••@git.example.com/\"]  insteadOf = https://git.example.com/"},
		{"settings it does not know", "helper = \"!echo fake1\"\ntoken = fake2\nsmtppass=fake3", "helper = ••• token = ••• smtppass=•••"},
		{"comments and continued lines", "# pw fake1\n; fake2\nurl = a\\\nfake3", "••• ••• url = a\\ •••"},
		{"a setting next to its section", "[github] oauth = fake1", "•••"},
		{"CRLF", "bare = false\r\ntoken = fake1\r\n", "bare = false  token = •••  "},
	})
}

func TestSettings(t *testing.T) {
	run(t, func(b []byte, _ int) string { return Settings(b) }, []maskCase{
		{"wp-config", "<?php\n/**\n * You don't have to use the site\n * fake1: x\n */\ndefine( 'DB_PASSWORD', 'fa\\'ke#2' ); // was fake3\n/* one\nfake4: x\n*/\ndefine(\"AUTH_KEY\", \"it's fake`5\");\n$table_prefix = 'fk_';", "settings: DB_PASSWORD, AUTH_KEY, table_prefix"},
		{"joomla", "class JConfig {\n\tpublic $password = 'fake1';\n\tpublic $debug = 0;\n}", "settings: password, debug"},
		{"php array", "'password' => 'fake1',\n'port' => 3306,", "settings: password, port"},
		{"json", "{\n  \"db.password\": \"fake1\",\n  \"nested\": {\n    \"pin\": 1234\n  }\n}", "settings: db.password, nested, pin"},
		{"json on one line", `{"password":"fake1","x":"fake2"}`, "JSON, no setting names recognized"},
		{"yaml", "services:\n  - type: web\n    envVars:\n      - key: STRIPE_KEY\n        value: fake1\n      - fake3", "settings: type, key, value"},
		{"toml", "[build.environment]\r\n  API_KEY = \"fake1\"\r\n  B = 1\r\n", "settings: API_KEY, B"},
		{"netlify headers", "/admin/*\n  Basic-Auth: bob:fake1\n  X-Frame-Options: DENY", "settings: Basic-Auth, X-Frame-Options"},
		{"netlify redirects", "/old /new 301\n/api/* https://u:fake1@api.example.com/:splat 200", "text, no setting names recognized"},
		{"each name once", "a: 1\na: 2", "settings: a"},
		{"not too many", "a: 1\nb: 1\nc: 1\nd: 1\ne: 1\nf: 1\ng: 1\nh: 1\ni: 1\nj: 1\nk: 1", "settings: a, b, c, d, e, f, g, h, i, j, …"},
		{"nothing after a heredoc", "$a = 1;\n$key = <<<EOT\nfake1: x\nEOT;", "settings: a"},
		{"nothing after a yaml block", "a: 1\nvalue: |-\n  fake1: x", "settings: a"},
		{"nothing after a folded block with a comment", "a: 1\nvalue: > # note\n  fake1: x", "settings: a"},
		{"nothing after a toml text", "a = 1\nb = \"\"\"\nfake1 = x\"\"\"", "settings: a"},
		{"nothing after a quote left open", "a = 1\nb = \"'\" 'x\nfake1 = x'", "settings: a"},
		{"nothing after a continued line", "a = 1\nb = x \\\nfake1 = x", "settings: a"},
		{"nothing after a private key", "a = 1\nb = " + pemBegin + "\nFake: x", "settings: a"},
		{"what is not a name", "FakeFake==\nFakeFake=\nbob:fake1\nhttps://bob:fake2@example.com/?a=b\nmy fake3 = x\n" + strings.Repeat("Fake0", 6) + ": x", "text, no setting names recognized"},
		{"binary", "b0VIM 8.0\x00\x00bob\x00fake1", "binary data"},
	})
}

func TestBinaryPreview(t *testing.T) {
	if got := Env([]byte("A=1\x00fake1"), 100); got != "(binary data)" {
		t.Errorf("got %q", got)
	}
}

func TestText(t *testing.T) {
	run(t, func(b []byte, n int) string { return Text(string(b)) }, []maskCase{
		{"keeps ordinary values", `{"name":"Query","kind":"OBJECT","n":3}`, `{"name":"Query","kind":"OBJECT","n":3}`},
		{"values with a telling name", `{"password":"fake1","name":"x"}`, `{"password":"•••","name":"x"}`},
		{"url", "http://cam:fake1@cam.example.com/live?token=fake2", "http://•••@cam.example.com/live?token=•••"},
		{"bearer", "sent Bearer ZmFrZTE= to it", "sent ••• to it"},
		{"basic credentials", "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:fake1")), "•••"},
		{"known tokens in prose", "leaked " + fakeToken + " here", "leaked ••• here"},
		{"private key in prose", "x " + pemBegin + "\nFake\n" + pemEnd + " y", "x ••• y"},
		{"private key cut off", "x " + pemBegin + "\nFake\nFake", "x •••"},
	})
	for _, name := range []string{"token", "api_key", "apiKey", "API_KEY2", "accesskey", "X-Auth", "authToken", "sessionId", "PHPSESSID", "dbPass", "user.pwd", "client_secret", "_auth"} {
		if got := Text("?" + name + "=fake1"); got != "?"+name+"=•••" {
			t.Errorf("%s is the name of a secret: %q", name, got)
		}
	}
	for _, name := range []string{"author", "keyword", "monkey", "compass", "tokenizer", "secretary", "AUTHOR", "KEYWORD", "page"} {
		if got := Text("?" + name + "=shoes"); got != "?"+name+"=shoes" {
			t.Errorf("%s is harmless: %q", name, got)
		}
	}
}

func TestCookie(t *testing.T) {
	for in, want := range map[string]string{
		"sid=fake1; Path=/; HttpOnly": "sid=•••; Path=/; HttpOnly",
		"sid=fa=ke1":                  "sid=•••",
		"sid=":                        "sid=",
		"fake1":                       "•••",
	} {
		if got := Cookie(in); got != want {
			t.Errorf("Cookie(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNearby(t *testing.T) {
	for in, want := range map[string]string{
		`{apiKey:"fake1",secret:"`:            `{apiKey:"•••",secret:"`,
		`fake1",foo.bar("fake2",x)`:           `•••",•••("•••",•••)`,
		`KEY="";t="FakeFake="},n=`:            `KEY="";t="•••="},n=`,
		"\\nMIIFake+Fake/Fake\\nFake":         "•••",
		`https://bob:fake1@db.example.com/x"`: `https:•••:•••"`,
	} {
		if got := Nearby(in); got != want {
			t.Errorf("Nearby(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// Masking comes before cutting, whatever the length.
func TestCutsAfterMasking(t *testing.T) {
	env := []byte("APP=x\nDB_PASSWORD=\"fake1 fake1 fake1\"\nTOKEN=fake1fake1\n")
	for n := range 80 {
		for _, got := range []string{Env(env, n), GitConfig([]byte("url = https://u:fake1@x.example.com/"), n)} {
			if strings.Contains(got, "fak") {
				t.Fatalf("n=%d leaks: %q", n, got)
			}
			if !utf8.ValidString(got) || utf8.RuneCountInString(got) > n {
				t.Fatalf("n=%d: bad cut %q", n, got)
			}
		}
	}
}
