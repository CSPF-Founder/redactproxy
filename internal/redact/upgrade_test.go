package redact

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// upgradeCase is a text and what v1.0.0 sent for it.
type upgradeCase struct{ Text, Sent string }

// TestUpgradeFromV100 opens an engagement that the real v1.0.0 made, with
// every kind of value in it. What v1.0.0 sent, which the agent and the model
// still have in their history, comes back as it was, and the same texts are
// hidden and restored with the old placeholders in the store.
//
// The files are made by v1.0.0 itself: copy this file into internal/redact
// of a checkout of that version, and run it with WRITE_V100_STORE=<folder>.
func TestUpgradeFromV100(t *testing.T) {
	if dir := os.Getenv("WRITE_V100_STORE"); dir != "" {
		writeUpgrade(t, dir)
		return
	}
	var cases []upgradeCase
	if err := json.Unmarshal(unzip(t, "testdata/v1.0.0-cases.json.gz"), &cases); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tokens.db")
	if err := os.WriteFile(path, unzip(t, "testdata/v1.0.0-tokens.db.gz"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	store.SetExtendedIPv4Pool(true)
	entries, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	old := map[string]string{}
	for _, en := range entries {
		old[en.Real] = en.Token
	}
	e := New(store, DefaultDetectors()...)
	for _, c := range cases {
		if got := e.Detokenize(c.Sent); got != c.Text {
			t.Errorf("v1.0.0 sent %q for %q; it comes back as %q", c.Sent, c.Text, got)
		}
	}
	for _, c := range cases {
		sent, err := e.Tokenize(c.Text)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.Detokenize(sent); got != c.Text {
			t.Errorf("%q is sent as %q and comes back as %q", c.Text, sent, got)
		}
		if again, err := e.Tokenize(c.Sent); err != nil || e.Detokenize(again) != c.Text {
			t.Errorf("what v1.0.0 sent, %q, is now sent as %q, %v", c.Sent, again, err)
		}
	}
	for real, token := range old {
		if now, ok := store.LookupToken(real); !ok || now != token {
			t.Errorf("%q had %q, and now %q", real, token, now)
		}
	}
	if len(old) < 550 {
		t.Errorf("only %d entries", len(old))
	}
}

func unzip(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func writeUpgrade(t *testing.T, dir string) {
	path := filepath.Join(dir, "tokens.db")
	store, err := tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e := New(store, DefaultDetectors()...)
	var cases []upgradeCase
	add := func(text string) {
		sent, err := e.Tokenize(text)
		if err != nil {
			t.Fatal(err)
		}
		if e.Detokenize(sent) == text && sent != text { // v1.0.0's own losses do not count
			cases = append(cases, upgradeCase{text, sent})
		}
	}
	const h32, h64 = "8846f7eaee8fb117ad06bdd830b7586c", "4f3c2b1a9d8e7f605a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b"
	const mixed = "a1B2c3D4e5F6g7H8" + "i9J0k1L2m3N4o5P6" + "q7R8s9T0"
	for _, text := range []string{
		"host 10.20.4.11 and 10.20.4.12:443, net 10.20.4.0/24, 10.20.4.*", "ip-10-20-4-11.ec2.internal", "[2a03:2880:f12f:83:face:b00c:1:25de]:443 2a03:2880:f12f:83::25", "arp 00:50:56:b9:1c:7e",
		"https://portal.acmebank.com/x dc01.corp.acmebank.co.uk acmebank.local files.acmebank.com", `portal\.acmebank\.com acmebank[.]com`, "jane.roe@acmebank.com, bob@mail.acmebank.co.uk, jane.roe@gmail.com, info@outlook.com",
		"call 415-732-2671, (415) 732-2672, +14157322673, +1 415 732 2674, 415.732.2675, +1.4157322676, 415 732 2677", "tel:+14157322678", "+91 98450 12345", "tel +919845012346", "+44 20 7946 0958, +49 30 901820", "+971 50 123 4567", "fax +44.2079460959", "+33 1 42 68 53 00",
		"aadhaar 2345 6789 0124, PAN ABCPK1234F", "aadhaar 345678901238", "password=Harbor!Lamp42", "DB_PASSWORD='S3cretPass9'", `{"password":"quiet river 9"}`, "[+] ACMEBANK\\jdoe:Winter#2024x (Pwn3d!)", "sshpass -p Granite77x ssh root@10.20.4.11",
		"postgres://app:2024#Winter!x@db01.acmebank.com:5432/erp", "mysql://root:root@10.20.4.12/x", "mongodb+srv://svc:p$word7@cluster0.acmebank.net/a", "https://bob:Winter%232024x@portal.acmebank.com/", "redis://:Zq9mN8pp@cache:6379/0", "Server=10.20.4.13;Database=erp;User Id=sa;Password=Copper#Moon21;",
		"svc:1105:aad3b435b51404eeaad3b435b51404ee:" + h32 + ":::", "root:$6$abcdefgh$" + strings.Repeat("Zm9vYmFyYmF6cXV4MTIz", 5)[:86] + ":19000:0:99999:7:::", "NTLM hash: 9946f7eaee8fb117ad06bdd830b7586c", "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
		"WS01$:1106:aad3b435b51404eeaad3b435b51404ee:7746f7eaee8fb117ad06bdd830b7586c:::", "Authorization: Bearer " + mixed, "api_key: " + mixed + "x1", "client_secret=" + h64[:40], "Cookie: JSESSIONID=" + strings.ToUpper(h32),
		"AKIA" + "Q7XRPLMN2VBTCD4E", "aws_secret_access_key = wJalrXUtnFEM" + "IK7MDENGbPxRf" + "iCYzzKEY4242QQQ", "ghp_" + mixed[:36], "glpat-" + "a1B2c3D4e5F6g7H8i9J0", "xoxb-" + "123456789012-1234567890123-" + mixed[:24], "https://hooks.slack.com/" + "services/T00000001/B00000001/" + mixed[:24],
		"sk_" + "live_" + mixed[:24], "AIzaSyD" + mixed[:32], "npm_" + mixed[:36], "AC" + h32, "SG." + mixed[:22] + "." + mixed + "abc", "dop_v1_" + h64, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"AccountKey=" + strings.Repeat("Zm9vYmFyYmF6cXV4MTIz", 5)[:86] + "==", "dckr_pat_" + mixed[:27], "hvs." + mixed + mixed + mixed[:15], "sk-ant-api03-" + mixed + mixed + "abcdefghijkl-AA", "sk-proj-" + mixed[:20] + "T3BlbkFJ" + mixed[:20], "rzp_live_" + mixed[:14],
		"csrf_token=ImMyYjM3YWJhN2RlNzg0MDM0NDgw.Dudyfw.q4PuqxwtjVP8GhkK5xzf1dsLYg", `cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"`, "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEpAIBAAKCAQEA", 8) + "\n-----END RSA PRIVATE KEY-----", "CCIPAT_" + mixed[:22] + "_" + h64[:40],
		"QWRtaW46IHBhc3N3b3JkPUhhcmJvciFMYW1wNDIgYXQgMTAuMjAuNC4xMQ==", "DC=corp,DC=acmebank,DC=com",
	} {
		add(text)
	}
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)zorblax")})))
	add("the Zorblax project of ZORBLAX and www.zorblax.com")
	e.SetDetectors(DefaultDetectors())
	for _, et := range []tokenstore.EntityType{tokenstore.EntityArtifactory, tokenstore.EntityBitbucket, tokenstore.EntityCloudflare, tokenstore.EntityGPPCPassword, tokenstore.EntitySnyk, tokenstore.EntityTerraform} {
		real := "Value-of-" + string(et) + "-4711"
		token, err := store.GetOrCreateToken(real, et)
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, upgradeCase{"x " + real + " y", "x " + token + " y"})
	}
	for i := range 520 { // past both ranges of IPv4 placeholders
		if i == 500 {
			store.SetExtendedIPv4Pool(true)
		}
		if _, err := store.GetOrCreateToken(fmt.Sprintf("172.%d.%d", 16+i/250, i%250), tokenstore.EntityIPNetwork); err != nil {
			t.Fatal(err)
		}
	}
	add("late 172.18.19.7 and 172.18.10.9:80")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := json.Marshal(cases)
	for name, data := range map[string][]byte{"v1.0.0-tokens.db.gz": db, "v1.0.0-cases.json.gz": list} {
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		_, _ = z.Write(data)
		_ = z.Close()
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d cases", len(cases))
}
