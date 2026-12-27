package redact

import (
	"strings"
	"testing"
)

func TestLDAPName_DomainComponentInFull(t *testing.T) {
	for _, in := range []string{"commonName=x-CA/domainComponent=acmebank/domainComponent=local", "domainComponent=local, domainComponent=acmebank", "ssl-cert: Issuer: commonName=corp-DC01-CA/domainComponent=corp/domainComponent=acmebank/domainComponent=com", "DomainComponent = acmebank, DomainComponent = com", "7:domainComponent=acmebank,domainComponent=local"} {
		e, _ := newTestEngine(t)
		suffix := ".local"
		if strings.Contains(in, "com") && strings.HasSuffix(in, "com") {
			suffix = ".com"
		}
		label, _, _ := strings.Cut(mustTokenize(t, e, "acmebank"+suffix), ".")
		out := mustTokenize(t, e, in)
		if strings.Contains(out, "acmebank") || !strings.Contains(out, label) {
			t.Errorf("%q -> %q, and the domain is %q", in, out, label)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q -> %q restored to %q", in, out, back)
		}
		if again := mustTokenize(t, e, out); again != out {
			t.Errorf("%q changes to %q", out, again)
		}
	}
}
