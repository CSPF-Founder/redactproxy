package redact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestBase64_NearlyText(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	environ := "SHELL=/bin/bash\x00DB_HOST=10.20.30.40\x00PATH=/usr/bin:/bin\x00APP_URL=https://portal.acmecorp-fixture.com\x00TERM=xterm\x00"
	latin := "APP_NAME=Caf\xe9 R\xe9publique\nDB_HOST=10.20.30.40\nMAIL_FROM=jane.roe@acmecorp-fixture.com\n"
	cp1252 := "NOTE=\x93quoted\x94 \x96 costs 5 \x80\nHOST=portal.acmecorp-fixture.com\n"
	stray := "banner \x07\x01 SSH host 10.20.30.40 port 22, more plain text after it\n"
	var cases []leakCase
	for name, s := range map[string]string{"environ": environ, "latin-1": latin, "windows-1252": cp1252, "stray control characters": stray} {
		run := enc(s)
		cases = append(cases, leakCase{name, "x: " + run + " y", []string{run[:24]}, []string{"x: ", " y"}},
			leakCase{name + ", wrapped", wrap64(run, 64, "\n") + "\n$ ", []string{run[:24]}, []string{"\n$ "}})
	}
	runLeakCases(t, cases)
}

// Real binaries hold hosts and names too, but no stretch of one is text.
func TestBase64_BinariesLeftAlone(t *testing.T) {
	text := strings.Repeat("server portal.acmecorp-fixture.com at 10.20.30.40\n", 40)
	var gz, zp, tr bytes.Buffer
	g := gzip.NewWriter(&gz)
	_, _ = g.Write([]byte(text))
	_ = g.Close()
	z := zip.NewWriter(&zp)
	for _, name := range []string{"portal.acmecorp-fixture.com.conf", "b.txt"} {
		f, _ := z.Create(name)
		_, _ = f.Write([]byte(text))
	}
	_ = z.Close()
	a := tar.NewWriter(&tr)
	_ = a.WriteHeader(&tar.Header{Name: "portal.acmecorp-fixture.com.conf", Size: 5, Mode: 0o600})
	_, _ = a.Write([]byte("hello"))
	_ = a.Close()
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	var same_ []string
	for _, data := range [][]byte{gz.Bytes(), zp.Bytes(), tr.Bytes(), exe[:60000], append([]byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj <</URI(http://portal.acmecorp-fixture.com)>>\nstream\n"), gz.Bytes()...)} {
		run := base64.StdEncoding.EncodeToString(data)
		same_ = append(same_, "x "+run, wrap64(run, 76, "\n")+"\n")
	}
	runLeakCases(t, same(same_...))
}
