package redact

import (
	"strings"
	"testing"
)

func TestHashForms(t *testing.T) {
	const (
		h16 = "4f3c2b1a9d8e7f60"
		h32 = "8846f7eaee8fb117ad06bdd830b7586c"
		lm  = "aad3b435b51404eeaad3b435b51404ee"
		h64 = "4f3c2b1a9d8e7f605a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b"
	)
	for _, tt := range [][]string{
		{"Rubeus.exe asktgt /user:svc_sql /rc4:" + h32 + " /ptt", h32}, {"/user:svc_sql /aes256:" + h64, h64}, {"/ntlm:" + h32, h32}, {"/aes128:" + h32, h32}, {"/des:" + h16, h16},
		{"[*]       rc4_hmac             : " + h32, h32}, {"[*]       aes256_cts_hmac_sha1 : " + h64, h64}, {"      aes256_hmac       (4096) : " + h64, h64}, {"      rc4_hmac_nt       (4096) : " + h32, h32},
		{`acmebank.local\svc:aes256-cts-hmac-sha1-96:` + h64, h64}, {"svc:des-cbc-md5:" + h16, h16}, {"[*] Using rc4_hmac hash: " + strings.ToUpper(h32), strings.ToUpper(h32)},
		{"\t\tNT: " + h32, h32}, {"NTHash: " + h32, h32}, {`"nt_hash": "` + h32 + `"`, h32}, {"LMHash : " + h32, h32}, {"lm  - 0: " + h32, h32}, {"\t * DPAPI    : " + h32, h32}, {"NL$KM:" + h64, h64},
		{`[+] ACMEBANK\jdoe ` + h32, h32}, {"rmehta:" + h32 + ":Jaguar$5", h32, "Jaguar$5"}, {"john@acmebank.com:" + h32 + ":Falcon2026!", h32, "Falcon2026!"}, {`ACMEBANK\rmehta:` + h32 + `:Jaguar$5`, h32, "Jaguar$5"},
		{"Administrator:Kx9!mm2Qa:500:" + lm + ":" + h32 + ":::", h32, "Kx9!mm2Qa"}, {"root:Toor@123x:19000:0:99999:7:::", "Toor@123x"}, {"web:Kx9!2026:1001:1001::/home/web:/bin/sh", "Kx9!2026"},
		{"Loaded 1 password hash (NT [MD4 256/256 AVX2 8x3])\nTiger#2026       (rmehta)", "Tiger#2026"},
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, tt[0])
		for _, v := range tt[1:] {
			if strings.Contains(out, v) {
				t.Errorf("%q was sent as %q", tt[0], out)
			}
			if out := hidden(t, e, "again "+v+" here"); strings.Contains(out, v) {
				t.Errorf("%q is not hidden on its own later", v)
			}
		}
	}
	// A known one in the other letter case.
	e, _ := newTestEngine(t)
	hidden(t, e, "svc:1105:"+lm+":"+h32+":::")
	if out := hidden(t, e, "see "+strings.ToUpper(h32)); strings.Contains(out, strings.ToUpper(h32)) {
		t.Errorf("sent as %q", out)
	}
	unchanged(t,
		h32, h32+"  setup.exe", "etag: "+h32, "checksum="+h32, "commit "+h32, "setup.exe:"+h32+":1024", "build:"+h32+":latest", "id:"+h32, `{"digest":"`+h64+`"}`, "file.txt:"+h32, "trace:"+h32+":span1", "Windows NT: 4.0",
		"sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin", "daemon:*:19000:0:99999:7:::", "bin:!:19000:0:99999:7:::", "root:x:0:0:root:/root:/bin/bash", "1.2+deb9u1   (stretch)", "PRINT: "+h32, "cache_key "+h64,
	)
}
