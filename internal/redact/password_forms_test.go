package redact

import (
	"strings"
	"testing"
)

const formPw = "Winter2025!x"

// passwordFormSamples are texts with formPw or another secret in each form.
var passwordFormSamples = []struct{ name, in, secret string }{
	{"wp-config", `define('DB_PASSWORD', 'Winter2025!x');`, formPw},
	{"wp-config, double quotes", `define( "DB_PASSWORD", "Winter2025!x" );`, formPw},
	{"wp salt", `define('AUTH_KEY',  'k9$Qz!m"3#p (8@wR5^tY2&uI7*oP1[aS4]dF6');`, `k9$Qz!m"3#p (8@wR5^tY2&uI7*oP1[aS4]dF6`},
	{"netrc", "machine h.acmebank.com login bob password Winter2025!x", formPw},
	{"netrc, lines", "machine h\n  login bob\n  password Winter2025!x\n", formPw},
	{"xfreerdp", "xfreerdp /v:h /u:bob /p:Winter2025!x /cert:ignore", formPw},
	{"xfreerdp, quoted", "xfreerdp3 /v:h /u:bob '/x' /p:'Winter2025!x'", formPw},
	{"cmdkey", "cmdkey /add:h /user:bob /pass:Winter2025!x", formPw},
	{"rdesktop", "rdesktop -u bob -p Winter2025!x h", formPw},
	{"smbclient", "smbclient //h/c -U bob%Winter2025!x -c ls", formPw},
	{"rpcclient", "rpcclient -U 'CORP/bob%Winter2025!x' h", formPw},
	{"samba-tool", "samba-tool user list -H ldap://h -Ubob%Winter2025!x", formPw},
	{"net use, before", `net use \\h\c$ Winter2025!x /user:CORP\bob`, formPw},
	{"net use, after", `net use Z: \\h\c$ /user:CORP\bob Winter2025!x`, formPw},
	{"SecureString", "$p = ConvertTo-SecureString 'Winter2025!x' -AsPlainText -Force", formPw},
	{"SecureString, options first", `ConvertTo-SecureString -AsPlainText -Force -String "Winter2025!x"`, formPw},
	{"registry", "    DefaultPassword    REG_SZ    Winter2025!x\r\n", formPw},
	{"secretsdump autologon", "[*] DefaultPassword \n(Unknown User):Winter2025!x\n[*] DPAPI_SYSTEM", formPw},
	{"wlan", "    Key Content            : Winter2025!x\n", formPw},
	{"curl", "curl -s -u bob:Winter2025!x http://h/", formPw},
	{"curl, quoted", `curl -su "bob:Winter2025!x" http://h/`, formPw},
	{"curl, continued", "curl http://h/ \\\n  --user 'bob:Winter2025!x'", formPw},
	{"curl, continued, options between", "curl -k \\\n  -H 'Accept: x' \\\n\t-u bob:Winter2025!x http://h/", formPw},
	{"curl, a second one", "curl http://h/; curl -s https://curl.example/ -u bob:Winter2025!x", formPw},
	{"curl, a user named curl", "curl -u curl:Winter2025!x http://h/", formPw},
	{"curl, server and proxy", "curl -u a:$P --proxy-user bob:Winter2025!x http://h/", formPw},
	{"curl proxy", "curl --proxy-user bob:Winter2025!x http://h/", formPw},
	{"mysql", "mysql -h h -u root -pWinter2025!x app", formPw},
	{"mysqldump", "mysqldump -uroot -p'Winter2025!x' app", formPw},
	{"pgpass", "db.acmebank.com:5432:app:bob:Winter2025!x", formPw},
	{"pgpass, any", "*:*:*:bob:Winter2025!x", formPw},
	{"oracle", "jdbc:oracle:thin:bob/Winter2025!x@h:1521:x", formPw},
	{"ipsec", `10.1.2.3 10.1.2.4 : PSK "Winter2025!x"`, formPw},
	{"cisco", " enable password 7 0822455D0A16", "0822455D0A16"},
	{"snmp", "snmpwalk -v2c -c Winter2025x 10.1.2.3", "Winter2025x"},
	{"machine account", `CORP\DC01$:plain_password_hex:` + strings.Repeat("6a7b8c9d", 60), strings.Repeat("6a7b8c9d", 60)},
	{"dpapi", "dpapi_machinekey:0x" + strings.Repeat("9f8e7d6c", 5), strings.Repeat("9f8e7d6c", 5)},
	{"otpauth", "otpauth://totp/x:bob?secret=JBSWY3DPEHPK3PXP&issuer=x", "JBSWY3DPEHPK3PXP"},
	{"jenkins", "<password>{AQAAABAAAAAQeXhKc2Y5dGhpc2lzYXRlc3Q0NTY3ODkwMTI=}</password>", "AQAAABAAAAAQeXhKc2Y5dGhpc2lzYXRlc3Q0NTY3ODkwMTI="},
	{"docker", `{"auths":{"h":{"auth":"Ym9iOldpbnRlcjIwMjUheA=="}}}`, "Ym9iOldpbnRlcjIwMjUheA=="},
}

func TestPasswordForms(t *testing.T) {
	var cases []leakCase
	for _, s := range passwordFormSamples {
		cases = append(cases, leakCase{s.name, s.in, []string{s.secret}, nil})
	}
	runLeakCases(t, cases)
	for _, in := range []string{
		`define('DB_PASSWORD', 'password_here');`, `define('AUTH_KEY', 'put your unique phrase here');`, `define('DB_PASSWORD', getenv('X'));`, `define('API_KEY', '{api_key}');`,
		"machine h login bob password <password>", "xfreerdp /v:h /u:bob /p:$PASS", "xfreerdp /v:h /p", "smbclient //h/c -U bob%$PASS", "smbclient -U bob //h/c",
		`net use \\h\c * /user:bob`, `net use \\h\c /user:bob /persistent:no`, `net use \\h\c /user:bob *`, `ConvertTo-SecureString "$pw" -AsPlainText`, "ConvertTo-SecureString $pw",
		"curl -u $USER:$PASS http://h/", "curl http://h/ | tool -u bob:Winter2025!x", "curl http://h/; tool -u bob:Winter2025!x", "curl http://h/\ntool -u bob:Winter2025!x", "curl http://h/\n -- x\n-u bob:Winter2025!x", "tool -u bob:Winter2025!x", "curl -u bob: http://h/", "curl -u <user>:<password> http://h/", "curl http://h:8080/", "curl -U {user}:{password} x",
		"mysql -u root -p app", "mysql -P 3306 -h h", "mysql -p$PASS", "a3:18:d0:da:95:9f:05:d6:99:37:db:e0:81:b3:c8", "bob:5432:5432::/home/bob:/bin/bash", "main.go:5432:12:3:/x/y",
		"snmpwalk -v2c -c public h", "snmpget -c {community} h", "password 7 days old", `"auth": "aHR0cDovL3h5eg=="`, `"auth": "required"`, "Key Content", "otpauth://totp/x",
	} {
		if got := formPasswords(in); got != nil {
			t.Errorf("%s: found %q", in, in[got[0][0]:got[0][1]])
		}
	}
}

// The forms inside JSON, logs, URLs and HTML, as TestToolCredentials_Wrapped.
func TestPasswordForms_Wrapped(t *testing.T) {
	for _, s := range passwordFormSamples {
		for _, w := range wrappers {
			if w.name == "URL-encoded" || w.name == "markdown" && s.name == "pgpass, any" {
				continue // a "+" for a space is not decoded; see wrapperGaps. "***:*:" is no line of a file
			}
			e, _ := newTestEngine(t)
			in := w.wrap(s.in)
			out, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			if secret := changedPart(s.in, strings.Replace(s.in, s.secret, "\x00", 1)); strings.Contains(out, secret) {
				t.Errorf("%s, %s: left in %q", s.name, w.name, out)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%s, %s: restored\n     %q\nwant %q", s.name, w.name, back, in)
			}
		}
	}
}
