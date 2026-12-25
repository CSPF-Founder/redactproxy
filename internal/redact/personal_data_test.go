package redact

import (
	"strings"
	"testing"
)

func TestConsumerMail(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, tt := range [][2]string{
		{"mail jane.roe@gmail.com now", "@gmail.com now"}, {"JRoe77@outlook.com", "@outlook.com"}, {"jane_roe@hotmail.co.uk", "@hotmail.co.uk"},
		{"jane@yahoo.com, x", "@yahoo.com, x"}, {"jane.roe@proton.me", "@proton.me"}, {"mailto:jane.roe@icloud.com?x", "@icloud.com?x"},
	} {
		out, err := e.Tokenize(tt[0])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(out), "roe") || strings.Contains(out, "jane") || !strings.HasSuffix(out, tt[1]) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
		if back := e.Detokenize(out); !strings.EqualFold(back, tt[0]) {
			t.Errorf("%q came back as %q", tt[0], back)
		}
	}
	for _, text := range []string{"noreply@gmail.com", "support@outlook.com", "no-reply@yahoo.com", "user@gmail.com", "test@gmail.com", "see gmail.com", "example@gmail.com", "admin@gmail.com"} {
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestCards(t *testing.T) {
	e, _ := newTestEngine(t)
	// One number, one placeholder, written as the number is.
	a, b, c := hidden(t, e, "card 4539 5787 6362 1486 exp"), hidden(t, e, "card 4539578763621486"), hidden(t, e, `"4539-5787-6362-1486"`)
	if strings.Contains(a+b+c, "4539") || strings.ReplaceAll(a[5:24], " ", "") != b[5:] || strings.ReplaceAll(c[1:20], "-", "") != b[5:] {
		t.Errorf("%q, %q, %q", a, b, c)
	}
	for _, n := range []string{"5425233430109903", "2223000048410010", "374245455400126", "3742 454554 00126", "6011000991300009", "3566002020360505", "30569309025904", "6521 1111 2222 3334"} {
		if !luhnValid(stripNonDigits(n)) {
			t.Fatalf("%s: a wrong sample", n)
		}
		if out := hidden(t, e, "paid with card "+n+"."); strings.Contains(out, n) {
			t.Errorf("%s was sent", n)
		}
	}
	for _, text := range []string{
		"4539578763621487", "id 14539578763621486", "45395787636214861234", "0.4539578763621486", "x4539578763621486", "4539578763621486x", "4539578763621486-01",
		"2251799813685251", "4111111111111111", "4242 4242 4242 4242", "9539578763621486", "1735113600000000", "4539 5787 6362 1486 1", "4539 57876362 1486", "f=4539578763621486.5", "/4539578763621486/", "5425-2334 3010-9903",
	} {
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestIBAN(t *testing.T) {
	e, _ := newTestEngine(t)
	a, b := hidden(t, e, "IBAN GB29 NWBK 6016 1331 9268 19, due"), hidden(t, e, "GB29NWBK60161331926819")
	if strings.Contains(a+b, "NWBK") || strings.Contains(a+b, "9268") || !strings.HasPrefix(b, "GB00") || strings.ReplaceAll(a[5:32], " ", "") != b {
		t.Errorf("%q, %q", a, b)
	}
	for _, n := range []string{"DE89370400440532013000", "FR14 2004 1010 0505 0001 3M02 606", "NL91ABNA0417164300", "ES91 2100 0418 4502 0005 1332"} {
		if out := hidden(t, e, "to "+n+" and more"); strings.Contains(out, n[len(n)-6:]) {
			t.Errorf("%s was sent as %q", n, out)
		}
	}
	for _, text := range []string{"DE89370400440532013001", "GB29NWBK601613319268", "XX29NWBK60161331926819", "ADE89370400440532013000", "DE893704004405320130001", "de89370400440532013000"} {
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestSSNAndUKPhones(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, tt := range [][2]string{
		{"SSN: 536-90-4399", "4399"}, {"ssn=536904399", "4399"}, {"Social Security Number 536 90 4399", "4399"}, {`"ssn": "536-90-4399"`, "4399"},
		{"later 536-90-4399 again", "4399"}, // known now
		{"Tel: 020 7946 0958", "0958"}, {"phone 07700 900123", "900123"}, {"Mobile: 07700900123", "900123"}, {"call (0161) 496 0000", "496 0000"}, {"Fax 01632-960001", "960001"},
	} {
		if out := hidden(t, e, tt[0]); strings.Contains(out, tt[1]) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
	}
	if _, ok := e.store.LookupToken("+442079460958"); !ok {
		t.Error("a UK number is not stored like the same one with +44")
	}
	fresh, _ := newTestEngine(t)
	for _, text := range []string{
		"536-90-4399", "ssn: 000-12-3456", "ssn: 666-12-3456", "SSN 900-12-3456", "ssn_length = 9", "ref 536904399", "020 7946 0958", "07700 900123", "phone 12345678901",
		"tel: 0000 000 0000", "phone_id = 07700900123456", "call 0x07700900123", "ssnfoo 536904399",
	} {
		if out := hidden(t, fresh, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
