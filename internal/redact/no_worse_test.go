package redact

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"hash/fnv"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// TestNoWorseThanV100 holds this version to what v1.0.0 hid: the same
// generated texts, every kind of value in many spellings between different
// neighbours, in quotes, in escapes and cut by a line break. testdata/v1.0.0-hidden.gz has, for each text, the
// words v1.0.0 did not send. Each must be hidden now as well, or be one of
// intendedV100.
//
// The file is made by v1.0.0 itself: copy this file into internal/redact of
// a checkout of that version, and run the test with WRITE_V100=<file>.
func TestNoWorseThanV100(t *testing.T) {
	texts := compareTexts()
	file := filepath.Join("testdata", "v1.0.0-hidden.gz")
	if out := os.Getenv("WRITE_V100"); out != "" {
		f, err := os.Create(out)
		if err != nil {
			t.Fatal(err)
		}
		z, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
		lines := make([]string, len(texts))
		var wg sync.WaitGroup
		for part := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := part; n < len(texts); n += 8 {
					sent, _ := sendOnce(t, texts[n])
					lines[n] = fmt.Sprintf("%08x %s\n", textID(texts[n]), hiddenBits(texts[n], sent))
				}
			}()
		}
		wg.Wait()
		for _, line := range lines {
			fmt.Fprint(z, line)
		}
		if z.Close() != nil || f.Close() != nil {
			t.Fatal("could not write", out)
		}
		return
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var reference []string
	for lines := bufio.NewScanner(z); lines.Scan(); {
		reference = append(reference, lines.Text())
	}
	if len(reference) != len(texts) {
		t.Fatalf("%d texts, and %d in the file; make it again with v1.0.0", len(texts), len(reference))
	}
	every := 1
	if raceDetectorEnabled {
		every = 20 // it looks for races, and takes ten times as long
	}
	var worse atomic.Int64
	var wg sync.WaitGroup
	for part := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := part * every; n < len(texts); n += 8 * every {
				worse.Add(int64(compareOne(t, texts[n], reference[n])))
			}
		}()
	}
	wg.Wait()
	t.Logf("%d texts, %d words v1.0.0 hid and this version sends", len(texts)/every, worse.Load())
}

// compareOne returns how many words of text v1.0.0 hid and this version
// sends.
func compareOne(t *testing.T, text, reference string) (worse int) {
	id, bits, _ := strings.Cut(reference, " ")
	if id != fmt.Sprintf("%08x", textID(text)) {
		t.Errorf("%.80q is not the text of the file; make it again with v1.0.0", text)
		return 0
	}
	sent, back := sendOnce(t, text)
	if !strings.EqualFold(back, text) {
		t.Errorf("%q came back as %q (sent %q)", text, back, sent)
	}
	now := hiddenBits(text, sent)
	for range 3 { // a random placeholder can hold the word by accident
		if !anyWorse(bits, now) {
			break
		}
		sent, _ = sendOnce(t, text)
		both := []byte(now)
		for i, b := range hiddenBits(text, sent) {
			if b == '1' {
				both[i] = '1' // hidden, only not by the look of it before
			}
		}
		now = string(both)
	}
	for i, w := range compareWords(text) {
		if bits[i] == '1' && now[i] == '0' && !intendedV100(text, w) {
			if worse++; worse == 1 {
				t.Errorf("%q: v1.0.0 hid %q, sent now as %q", text, w, sent)
			}
		}
	}
	return worse
}

func anyWorse(before, now string) bool {
	for i := range before {
		if before[i] == '1' && now[i] == '0' {
			return true
		}
	}
	return false
}

// intendedV100 reports whether word is sent on purpose where v1.0.0 hid it.
// One more is not in these texts: MAC addresses in a row of 16 or more pairs,
// as in a packet written in pairs. Such a row is nearly always a fingerprint.
func intendedV100(text, word string) bool {
	if strings.HasPrefix(word, "0025") && strings.Contains(text, ":0000:0025") {
		return true // the last part of an IPv6 address is kept, "::25" in v1.0.0
	}
	view, _, _ := unescapedView(text)
	switch word {
	case "john", "smith", "backup", "root", "5432", "host", "HOST", "hostname", "files", "portal", "dc01", "db01", "corp":
		// v1.0.0 replaced a whole login in a link, with its host. Now the
		// password and the domain are, and the rest can be read: the user
		// name, the port, the labels of the host, and names of variables.
		// The same for a host with its dots escaped behind an escape.
		return strings.Contains(text+view, "://") || strings.HasPrefix(text, "%0A"+word)
	case "5000":
		// Three groups on lines of their own are a list, as in a table.
		return strings.Contains(text, `736\n5000`) && strings.Contains(text, `212\n`)
	case "Phone", "Host", "Email", "0000":
		// What is joined to a value, and the zeros of an IPv6 placeholder.
		return true
	case "github":
		// The prefix of a key, which its placeholder shows; see KeyType.
		return strings.Contains(text, "github_pat_")
	case "234567890124":
		// Twelve digits alone are an account number or a time as often as
		// an Aadhaar number. They need the word near them.
		return !regexp.MustCompile(`(?i)aadhaar`).MatchString(text)
	}
	return false
}

func textID(text string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(text))
	return h.Sum32()
}

func sendOnce(t *testing.T, text string) (sent, back string) {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "")
	if err != nil {
		t.Error(err)
		return "", ""
	}
	store, err := tokenstore.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Error(err)
		return "", ""
	}
	defer func() { _ = store.Close() }()
	e := New(store, DefaultDetectors()...)
	for text != "" { // one message after the other
		message, rest, _ := strings.Cut(text, nextMessage)
		out, err := e.Tokenize(message)
		if err != nil {
			t.Errorf("%q: %v", message, err)
		}
		sent += out
		back += e.Detokenize(out)
		if text = rest; rest != "" {
			sent += nextMessage
			back += nextMessage
		}
	}
	return sent, back
}

// nextMessage stands between two messages of one conversation in a text.
const nextMessage = "\x00"

var (
	compareWordRe = regexp.MustCompile(`[A-Za-z0-9]{4,}`)
	escapeWordRe  = regexp.MustCompile(`\\{1,2}u00[0-9a-f]{2}|\\x[0-9a-f]{2}|\x1b\[[0-9;]*m|\\[nt]|%(?:25)?(?:0A|2[0-9A-Fa-f]|3[AaFf]|40)|&[a-z]+;`)
)

// compareWords are the words of text that are long enough to be no accident,
// without the escapes around them.
func compareWords(text string) []string {
	return compareWordRe.FindAllString(escapeWordRe.ReplaceAllString(text, " "), -1)
}

// hiddenBits has a "1" for each word of text that is not in sent.
func hiddenBits(text, sent string) string {
	left := map[string]bool{}
	for _, w := range compareWords(sent) {
		left[strings.ToLower(w)] = true
	}
	var b strings.Builder
	for _, w := range compareWords(text) {
		if left[strings.ToLower(w)] {
			b.WriteByte('0')
		} else {
			b.WriteByte('1')
		}
	}
	return b.String()
}

// compareTexts are the texts, always the same ones. All data is made up.
func compareTexts() (texts []string) {
	rnd := rand.New(rand.NewSource(20261225))
	pick := func(from []string) string { return from[rnd.Intn(len(from))] }
	hosts := []string{"portal.acmebank.com", "dc01.corp.acmebank.co.uk", "acmebank.in", "files.fjordline.net", "10.20.4.11", "172.16.9.77", "192.168.44.5", "88.12.9.41", "[2a03:2880:f12f:83::25]", "db01"}
	passwords := []string{"Harbor!Lamp42", "S3cretPass", "2024#Winter!x", "ab/cd9XyZ", "Winter2024", "p@ss7Word", "hunter22", "Zq9+mN8=", "correct-horse-9", "1)Secr3tPw", "99,Bottles!x", "p$word7", "Pa%23ss9", "Ünter2025", "quiet"}
	users := []string{"app", "john.smith", "svc_backup", "", "jane.roe%40acmebank.com", "sa", "root"}
	values := [][]string{
		{"10.20.4.11", "10.20.4.11:8443", "10.20.4.0/24", "10.20.4.*", "172.16.9.77", "88.12.9.41", "010.020.004.011", "10-20-4-11", "ip-10-20-4-11.ec2.internal"},
		{"2a03:2880:f12f:83:face:b00c:1:25de", "2a03:2880:f12f:83::25", "[2a03:2880:f12f:83::25]:443", "::ffff:10.20.4.11", "2a03:2880:f12f:83::/64", "fe80::250:56ff:feb9:1c7e%eth0"},
		{"00:50:56:b9:1c:7e", "00-50-56-B9-1C-7E", "0050.56b9.1c7e", "00:50:56:B9:1C:7E"},
		{"acmebank.com", "portal.acmebank.com", "dc01.corp.acmebank.co.uk", "ACMEBANK.COM", "acmebank.local", "acme-bank.in", "portal.acmebank.com:8443", "*.acmebank.com", "acmebank[.]com", `portal\.acmebank\.com`, "xn--mller-kva.de", "acmebank.azurewebsites.net"},
		{"jane.roe@acmebank.com", "Jane.Roe@AcmeBank.com", "jane.roe+x@mail.acmebank.co.uk", "jane.roe%40acmebank.com", "j@acmebank.in", "jane_roe@acmebank.local"},
		{"+14157322671", "415-732-2671", "(415) 732-2671", "+1 415 732 2671", "415.732.2671", "1-415-732-2671", "+1.4157322671", "415 732 2671", "+1-415-732-2671", "+91 98450 12345", "+919845012345", "+44 20 7946 0958", "+49 30 901820", "+33 1 42 68 53 00", "+971 50 123 4567", "+61 2 9374 4000"},
		{"2345 6789 0124", "ABCPK1234F", "234567890124"},
		{"AKIA" + "Q7XRPLMN2VBTCD4E", "wJalrXUtnFEM" + "IK7MDENGbPxRf" + "iCYzzKEY4242QQ", "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", "AIza" + "SyD4x9Q2vL8pR4tW6yB3nC5dF7gH1jK0lZq", "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
			"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "glpat-" + "a1B2c3D4e5F6g7H8i9J0", "SG." + "a1B2c3D4e5F6g7H8i9J0k1.L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0e1F2g"},
		{"aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c", "$6$abcdefgh$Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw12", "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234", "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"},
	}
	neighbours := []string{"%", "see %.", "host %, up", "(%)", "<%>", "[%]", "%: open", "a=%&b=2", "x=%;", "%|x", "url https://%/x", "https://x.example.com/?q=%", "-> %\n", "\t%\t", "scan_%.txt", "/loot/%/out", "%_x", "x-%", "%x", "**%**", "`%`", "% % %", "ID % 4", "Fax 1 %", "no. 7 %", "%\\n", "ssh root@%", "// %", "#%", "'%'@'%'", "+%", "-%", ">%", "|%", "x\n+%\n", "\n- %"}
	wraps := []string{"%", `"%"`, "'%'", `\"%\"`, `{"k":"%"}`, `"k\":\"%\"`, `\n%\n`, "%20%", `\u003c%\u003e`, "&quot;%&quot;", "&lt;%&gt;", "\x1b[31m%\x1b[0m", `\\n%`, "%0A%", `C:\\x\\%`, "> %", "| % |", `\t%`}
	put := func(form, value string) string { return strings.ReplaceAll(form, "%", value) }
	escaped := func(form, value string) string { // "%" is also part of some forms
		if i := strings.LastIndex(form, "%"); strings.Contains(form, "%2") || strings.Contains(form, "%0") {
			return form[:i] + value + form[i+1:]
		}
		return put(form, value)
	}
	for _, kind := range values {
		for _, v := range kind {
			for _, n := range neighbours {
				texts = append(texts, put(n, v))
			}
			for _, w := range wraps {
				texts = append(texts, escaped(w, v), escaped(w, "x "+v+" y"))
			}
			texts = append(texts, put(pick(neighbours), v+" "+pick(kind)), v+","+pick(kind)+","+pick(values[rnd.Intn(len(values))]))
		}
	}
	signs := []string{"+", "-", ">", "|", "+\t", "- ", "> ", "| ", "++"} // of a diff, a quote, a table
	links := []string{"postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss", "amqp", "amqps", "ldap", "ldaps", "ftp", "sqlserver", "http", "https", "jdbc:postgresql", "jdbc:mysql"}
	odd := []string{"${DB_HOST}", "$DB_HOST", "{host}", "<host>", "%s", "%(host)s", "$(hostname)", "db01:5432:foo", "10.20.4.11:o/r"}
	labels := []string{"password=%", "password: %", `"password": "%"`, "DB_PASSWORD=%", "PGPASSWORD='%'", "passwd: '%'", "dbPass = \"%\"", "pwd=%;", "Server=10.20.4.11;Uid=sa;Pwd=%;", "Server=db01;User Id=sa;Password=%;Encrypt=no", "[+] ACMEBANK\\jdoe:% (Pwn3d!)", "[-] acmebank.com\\jdoe:% STATUS",
		"sshpass -p '%' ssh x", "sshpass -p % ssh x", "evil-winrm -i 10.20.4.11 -u bob -p '%'", "nxc smb 10.20.4.11 -u bob -p '%'", "secretsdump.py acmebank/bob:'%'@10.20.4.11", "secretsdump.py acmebank/bob:%@10.20.4.11", "curl -u bob:'%' https://portal.acmebank.com", "curl -u 'bob:%' https://10.20.4.11/", "mysql -u root -p'%' erp",
		"<password>%</password>", `<add key="DbPassword" value="%" />`, "xfreerdp /u:bob /p:'%' /v:10.20.4.11", `net use \\fs01\x '%' /user:bob`, "password for bob: %", "Authorization: Bearer %x9x9x9x9x9x9x9x9", "smbclient -U 'bob%'"}
	for _, scheme := range links {
		for _, u := range users {
			for _, p := range passwords {
				host := pick(hosts)
				if rnd.Intn(4) == 0 {
					host = pick(odd)
				}
				link := scheme + "://" + u + ":" + p + "@" + host + pick([]string{"", "/", "/erp", ":5432/erp", "/x?a=b"})
				texts = append(texts, link, escaped(pick(wraps), link), escaped(pick(wraps), "url "+link+" now"), "x\n"+pick(signs)+link+"\ny")
			}
		}
	}
	for _, l := range labels {
		for _, p := range passwords {
			line := strings.Replace(l, "%", p, 1)
			texts = append(texts, line, escaped(pick(wraps), line), line+"\n"+strings.Replace(pick(labels), "%", pick(passwords), 1), "note: "+line+" and again "+p)
		}
	}
	for _, command := range toolCommands {
		for _, p := range passwords {
			for _, quote := range []string{"", "'", `"`} {
				line := withPassword(command, quote+p+quote)
				texts = append(texts, line, pick(signs)+line+"\n")
			}
		}
	}
	// An argument of one kind beside others in one text, as in real output.
	for range 1500 {
		var b strings.Builder
		for range 3 + rnd.Intn(4) {
			v := pick(values[rnd.Intn(len(values))])
			switch rnd.Intn(4) {
			case 0:
				b.WriteString(strings.Replace(pick(labels), "%", pick(passwords), 1))
			case 1:
				b.WriteString(escaped(pick(wraps), v))
			default:
				b.WriteString(put(pick(neighbours), v))
			}
			b.WriteString(pick([]string{" ", "\n", ", ", "\t", "; "}))
		}
		texts = append(texts, b.String())
	}
	texts = append(texts, otherSpellings(values, passwords, labels)...)
	return append(texts, escapedSpellings()...)
}

// otherSpellings are further ways to write a value of each type, each of them
// and the values above joined to a letter, a label, the number of a line or
// the name of a file, and wrapped over a line.
func otherSpellings(values [][]string, passwords, labels []string) (texts []string) {
	more := [][]string{
		{"+91-022-23456789", "+91-0484-2345678", "+91 09845012345", "+44 07911 123456", "+33 06 12 34 56 78", "+61 0412 345 678", "+971 050 123 4567", "+52 1 55 1234 5678", "+49 (0)30 901820", "+49 030 12345678", "+7 8 912 345 67 89", "+55 011 91234 5678", "+81 090 1234 5678", "+27 082 123 4567", "+39 06 1234 5678",
			"+34 612 34 56 78", "+65 9123 4567", "+353 087 123 4567", "+880 01712 345678", "+92 0300 1234567", "+44.2079460958", "+1 (415) 732-2671", "(415)732-2671", "1 415 732 2671", "001 415 732 2671", "415.732.2671 x12", "+1415-732-2671", "+91(22)23456789", "+91 9845-012-345", "+36 06 30 123 4567", "+90 0532 123 45 67", "+86 138 0013 8000", "+254 0712 345678", "+234 0803 123 4567"},
		{"10.20.4.011", "10.20.4.11/24", "10.20.4.11-20", "http://10.20.4.11:8080/x", "10.20.4.11.", "10.20.4.11,172.16.9.77", "169.254.10.20", "100.64.3.7"},
		{"2A03:2880:F12F:83:FACE:B00C:1:25DE", "2a03:2880:f12f:83::25%eth0", "fd12:3456:789a:1::1", "::ffff:a14:40b", "2a03:2880:f12f:0083:0000:0000:0000:0025"},
		{"0:50:56:b9:1c:7e", "005056b91c7e", "00.50.56.b9.1c.7e", "0050-56b9-1c7e"},
		{"AcmeBank.com", "acmebank.co.in", "www.acmebank.com.", "acmebank.com/login", "http://acmebank.com:8080", "acmebank%2Ecom", "acmebank.corp", "ws01.acmebank.lan", "acmebank.bank", "DC=acmebank,DC=com", "_ldap._tcp.dc._msdcs.acmebank.local", "acmebank.com$", "@acmebank.com"},
		{"<jane.roe@acmebank.com>", "mailto:jane.roe@acmebank.com", "Jane Roe <jroe@acmebank.com>", "jane.roe@acmebank.com.", "o'roe@acmebank.com", "jane.roe @acmebank.com", "JANE.ROE@ACMEBANK.COM", "jane-roe@acmebank.travel"},
		{"2345-6789-0124", "aadhaar 234567890124", "ABCPK1234F.", "PAN:ABCPK1234F", "abcpk1234f"},
		{"ASIA" + "Q7XRPLMN2VBTCD4E", "github_pat_" + "11ABCDEFG0a1B2c3D4e5F6g7_H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0e1F2g3H4i5J6", "Bearer a1B2c3D4e5F6g7H8i9J0k1L2", "Basic Ym9iOkhhcmJvciFMYW1wNDI=", "npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "hvs." + "CAESIJa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"},
		{"Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::", "jroe2:x:1000:1000:Jane:/home/jroe2:/bin/bash", "root:$6$abcdefgh$Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw12:19000:0:99999:7:::", "bob:$1$abcdefgh$Zm9vYmFyYmF6cXV4MTIzNA:19000::::::", "WEB01$:1105:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::", "$krb5tgs$23$*svc$ACMEBANK.LOCAL$x/db01*$0123456789abcdef0123456789abcdef$0123456789abcdef0123456789abcdef0123456789abcdef"},
	}
	joined := []string{"%", "x%", "%x", "Phone:%Email: x", "Host%", "%Host", "ID%.", "%and", "to%now", "12:%", "12-%", "notes.txt:%", "loot/notes.txt:12:%", "./a/b.log-7-%", "12\t%", "  12\u2192%", "+%", "a=%;b", "(%)x", "%\n%", "x %\r\ny", "key:%", "\"%\"x", "7. %", "[%]x"}
	for _, kind := range append(append([][]string{}, values...), more...) {
		for _, v := range kind {
			for _, form := range joined {
				texts = append(texts, strings.ReplaceAll(form, "%", v))
			}
			for i, c := range v { // a line break in place of a separator, or behind it
				if i > 0 && strings.ContainsRune(" -.:/@()", c) {
					texts = append(texts, "Call "+v[:i]+"\n"+v[i+1:], "Call "+v[:i+1]+"\n"+v[i+1:]+" now", v[:i+1]+"\n  "+v[i+1:])
				}
			}
		}
	}
	for _, l := range labels {
		for _, p := range passwords {
			line := strings.Replace(l, "%", p, 1)
			for _, form := range []string{"12:%", "conf/app.env:12:%", "app.env-3-%", "x%", "%\r\nHost: x", "\t%", "# %"} {
				texts = append(texts, strings.Replace(form, "%", line, 1))
			}
		}
	}
	return texts
}

// escapedSpellings are values of every type with what stands between their
// letters and digits escaped in every way, the first time they are seen and
// after a message with the value written plainly.
func escapedSpellings() (texts []string) {
	byLabel := map[string][]string{
		"phone":      {"212 736 5000", "212-736-5000", "(212) 736-5000", "+1 212 736 5000", "+1 (212) 736-5000", "+12127365000", "212.736.5000", "+4530123456", "+45 30 12 34 56", "+44 20 7946 0958", "+91-98450-12345", "+49 (0)30 901820", "020 7946 0958", "(020) 7946 0958"},
		"aadhaar":    {"2345 6789 0124", "2345-6789-0124"},
		"card":       {"4539 5787 6362 1486", "4539-5787-6362-1486"},
		"iban":       {"GB29 NWBK 6016 1331 9268 19"},
		"ssn":        {"536-90-4399", "536 90 4399"},
		"mac":        {"00:50:56:b9:1c:7e", "00-50-56-B9-1C-7E", "0050.56b9.1c7e", "0:50:56:b9:1c:7e"},
		"host":       {"10.20.4.11", "10.20.4.0/24", "2a03:2880:f12f:83:face:b00c:1:25de", "portal.acmebank.com", "jane.roe@acmebank.com", "jane.roe+x@acmebank.com", "https://portal.acmebank.com/x"},
		"password":   {"Harbor!Lamp42", "Lamp 42!Harbor", "ab/cd9XyZ+q", "(Lamp)-42x"},
		"login":      {`ACMEBANK\jdoe:Harbor!Lamp42`, "postgres://bob:Harbor!Lamp42@db01.acmebank.com/x"},
		"secret_key": {"wJalrXUtnFEM" + "IK7MDENGbPxRf" + "iCYzzKEY4242QQ", "Basic Ym9iOkhhcmJvciFMYW1wNDI="},
	}
	byte2 := func(form string) func(byte) string {
		return func(c byte) string { return fmt.Sprintf(form, c) }
	}
	only := func(space string, other func(byte) string) func(byte) string {
		return func(c byte) string {
			if c == ' ' {
				return space
			}
			return other(c)
		}
	}
	plain := func(c byte) string { return string(c) }
	forms := []func(byte) string{byte2("%%%02X"), byte2("%%%02x"), byte2("%%25%02X"), byte2(`\u%04x`), byte2(`\\u%04x`), byte2(`\x%02x`), only("+", byte2("%%%02X")), only("&nbsp;", plain), only(`\t`, plain), only(`\n`, plain)}
	labels := make([]string, 0, len(byLabel))
	for label := range byLabel {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	for _, label := range labels {
		for _, v := range byLabel[label] {
			seen := map[string]bool{v: true}
			for _, form := range forms {
				for _, kept := range []string{"", "-._:/@!"} { // what the encoder leaves
					var b strings.Builder
					for _, c := range []byte(v) {
						if isAlnumByte(c) || strings.IndexByte(kept, c) >= 0 {
							b.WriteByte(c)
						} else {
							b.WriteString(form(c))
						}
					}
					if seen[b.String()] {
						continue
					}
					seen[b.String()] = true
					for _, text := range []string{"%s", "<td>%s</td>", "GET /l?a=b&" + label + "=%s&x=1", `{"` + label + `":"%s"}`, strings.ToUpper(label) + ": %s now"} {
						text = strings.Replace(text, "%s", b.String(), 1)
						texts = append(texts, text, label+": "+v+nextMessage+text)
					}
				}
			}
		}
	}
	return texts
}

// toolCommands are command lines with a password at "%".
var toolCommands = []string{
	"impacket-secretsdump acmebank.com/bob:%@10.20.4.11", "psexec.py ACMEBANK/bob:%@10.20.4.11 whoami", "GetUserSPNs.py acmebank.com/bob:% -dc-ip 10.20.4.11 -request", "wmiexec.py bob:%@10.20.4.11", "getTGT.py acmebank.com/bob:%",
	"changepasswd.py acmebank/bob@10.20.4.11 -newpass %", "addcomputer.py -computer-name x -computer-pass % acmebank/bob", "evil-winrm -i 10.20.4.11 -u bob -p %", "nxc smb 10.20.4.11 -u bob -p % --shares", "netexec ldap 10.20.4.11 -u bob -p %", "crackmapexec smb 10.20.4.0/24 -u bob -p %",
	"smbmap -H 10.20.4.11 -u bob -p %", "certipy find -u bob@acmebank.com -p % -dc-ip 10.20.4.11", "certipy-ad req -u bob@acmebank.com -p %", "bloodhound-python -u bob -p % -d acmebank.com", "ldapdomaindump -u 'ACMEBANK\\bob' -p % 10.20.4.11",
	"hydra -l bob -p % ssh://10.20.4.11", "medusa -h 10.20.4.11 -u bob -p % -M smbnt", "bloodyAD -u bob -p % --host 10.20.4.11 get object x", "bloodyAD --host 10.20.4.11 set password bob %", "sshpass -p % ssh bob@10.20.4.11", "sshpass -p% ssh bob@10.20.4.11",
	"curl -u bob:% https://portal.acmebank.com/", "curl --user bob:% https://portal.acmebank.com/", "mysql -h 10.20.4.11 -u root -p% erp", "mysqldump -u root -p% erp", "xfreerdp /v:10.20.4.11 /u:bob /p:%", "xfreerdp3 /u:bob /p:% /v:10.20.4.11", "rdesktop -u bob -p % 10.20.4.11",
	"cmdkey /add:fs01 /user:bob /pass:%", `net use \\10.20.4.11\x % /user:bob`, `net use \\10.20.4.11\x /user:bob %`, "net user bob % /add", "net rpc password bob % -U admin", "smbclient //10.20.4.11/x -U bob%%", "rpcclient -U bob%% 10.20.4.11",
	"redis-cli -h 10.20.4.11 -a % ping", "redis-server --requirepass %", `psexec \\ws02 -u bob -p % cmd`, "schtasks /create /tn x /ru bob /rp % /tr y", "sqlplus scott/%@db01.acmebank.com", "ldapsearch -x -H ldap://10.20.4.11 -D cn=bob -w % -b dc=x", "ldapwhoami -x -w % -D cn=bob", "ldappasswd -x -w % -s % cn=bob",
	"SSHPASS=% sshpass -e ssh x", "PGPASSWORD=% psql -h 10.20.4.11", "mysql --password=% -u root", "nxc smb 10.20.4.11 -u bob --password %", "ConvertTo-SecureString % -AsPlainText -Force", "tool --user bob --pass=%", "set SMBPass %",
}

// withPassword puts one into a command. "%%" is a "%" of the command's own.
func withPassword(command, pass string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(command, "%%", "\x00%"), "%", pass), "\x00", "%")
}
