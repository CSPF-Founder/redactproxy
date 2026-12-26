package redact

import (
	"regexp"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// --- Windows logins: ACMEBANK\jdoe -------------------------------------------
//
// A word, a backslash and a word is also a path, a registry key or an
// escape in code. So something has to show that it is a login: where it
// stands, or the first part in capitals. Both parts are replaced, each by a
// placeholder of its own, and searched for on their own from then on (see
// knownValues), unless they are everyday words.

const (
	winDomain = `([A-Za-z0-9][A-Za-z0-9.-]{1,63})`
	winSlash  = `(\\{1,4})`
	winUser   = `([A-Za-z0-9_][\w.$-]{1,63})`
)

var (
	// winLoginRes are logins shown by what is around them: the result line
	// of netexec, a password hash behind it, a command, whoami, and a label.
	winLoginRes = []struct {
		re    *regexp.Regexp
		proof loginProof
		lines bool // the login stands on another line than what shows it
	}{
		{regexp.MustCompile(`\[[+*-]\][ \t]+` + winDomain + winSlash + winUser + `:`), byResult, false},
		{regexp.MustCompile(`(?:^|[^\w\\.-])` + winDomain + winSlash + winUser + `:(?:\d+:)?[0-9a-fA-F]{32}\b`), byCommand, false},
		{regexp.MustCompile(`(?i)(?:/user(?:name)?:|-credential[ \t]+|\brunas[ \t]+|-u(?:ser(?:name)?)?[ \t]+)["']?` + winDomain + winSlash + winUser), byCommand, false},
		{regexp.MustCompile(`(?i)\bwhoami(?:\.exe)?(?:[ \t][^\n]*)?\r?\n[ \t]*` + winDomain + winSlash + winUser), byCommand, true},
		{regexp.MustCompile(`(?i)\b(?:user(?:[ _-]?(?:name|id))?|account(?:[ _-]?name)?|login|logon|identity|samaccountname|run[ _-]?as(?:[ _-]?user)?|owner|principal|whoami)["']?[ \t]*(?:[:=]|\bis\b)[ \t]*["']?` + winDomain + winSlash + winUser), byLabel, false},
	}
	// netNTLMLoginRe is a captured response: user::DOMAIN:challenge:...
	netNTLMLoginRe = regexp.MustCompile(`(?m)(?:^|[\s"'])([\w.$-]{1,64})::([A-Za-z0-9][\w.-]{0,63}):[0-9a-fA-F]{16}:`)
	// capsLoginRe is a login by its form alone, in capitals and on its own.
	capsLoginRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(\[,;>|=*<{])([A-Z][A-Z0-9-]{2,14})(\\{1,4})([A-Za-z][A-Za-z0-9._-]{1,19}\$?)`)
	// fqdnLoginRe is one with the domain's full name.
	fqdnLoginRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(\[,;:=*<{])((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(\\{1,2})([A-Za-z][A-Za-z0-9._-]{1,19}\$?)`)
)

// noWinDomain are first parts that are no domain: Windows' own, registry
// keys, those of examples, and the names of folders in capitals.
var noWinDomain = wordSet(`nt authority builtin workgroup apppool service iis hklm hkcu hkcr hku hkcc hkey software system sam security hardware
	system32 syswow64 windows winnt program programs programdata users temp tmp localhost local domain mydomain yourdomain domainname example contoso fabrikam
	src bin lib libs include inc obj debug release docs doc test tests build dist data config etc var root null machine computer computername
	hostname server and or error warning info todo note fixme line tcp udp ip http https ftp usb com lpt dos unc path file files dir folder`)

// commonAccounts are user names that are the same everywhere.
var commonAccounts = wordSet(`admin administrator administrators guest guests root backup test krbtgt system user users username everyone public default
	defaultaccount defaultuser0 wdagutilityaccount localservice networkservice service sa sysadmin domain password name me you none null anonymous nobody`)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(s) {
		m[w] = true
	}
	return m
}

// isFolderName reports whether a second part with a capital is a folder or
// a namespace of code: an everyday word, but no person's name.
func isFolderName(user string) bool {
	low := strings.ToLower(user)
	if user[0] < 'A' || user[0] > 'Z' || low[1:] == user[1:] && (commonAccounts[low] || personNames[low]) {
		return false
	}
	if low[1:] == user[1:] {
		return commonWords()[low]
	}
	// "InvoiceMailer", but not "JohnSmith".
	parts, word := camelPartRe.FindAllString(user, -1), false
	if strings.Join(parts, "") != user || personNames[strings.ToLower(parts[0])] {
		return false
	}
	for _, part := range parts {
		word = word || commonWords()[strings.ToLower(part)]
	}
	return word
}

// isDeviceOrFolder reports whether dom\user is something else that Windows or
// a program writes that way: a hardware ID, an SQL Server instance, or a
// folder under a word or an abbreviation.
func isDeviceOrFolder(dom, user string) bool {
	low, d := strings.ToLower(user), strings.ToLower(dom)
	if strings.HasSuffix(dom, "-") || deviceBuses[d] || deviceIDRe.MatchString(user) || sqlInstanceRe.MatchString(user) {
		return true
	}
	if m := codeNameRe.FindStringSubmatch(user); m != nil && commonWords()[m[1]] && !personNames[m[1]] {
		return true // "assertEquals"
	}
	if !techWords[d] && !commonWords()[d] && len(d) > 3 {
		return false
	}
	// "RIGHT\space", "GCP\service-account": the second part has to look like
	// an account's name.
	if strings.HasPrefix(low, "admin") || low == "guest" || serviceNameRe.MatchString(low) {
		return false
	}
	words := strings.FieldsFunc(low, func(r rune) bool { return r < 'a' || r > 'z' })
	for _, w := range words {
		if personNames[w] {
			return false
		}
	}
	if techWords[d] {
		return true
	}
	for _, w := range words {
		if len(w) >= 4 && !commonWords()[w] {
			return false
		}
	}
	return true
}

// inTeX reports whether the line around the login at m has TeX commands in it,
// or the login ends in one: "ABBR\endcsname".
func inTeX(text string, m []int) bool {
	if teXCommands[text[m[6]:m[7]]] {
		return true
	}
	start := max(0, m[2]-120)
	start += strings.LastIndexByte(text[start:m[2]], '\n') + 1
	end := min(len(text), m[7]+120)
	if i := strings.IndexByte(text[m[7]:end], '\n'); i >= 0 {
		end = m[7] + i
	}
	return hasTeXCommand(text, start, m[2]) || hasTeXCommand(text, m[7], end)
}

func hasTeXCommand(text string, from, end int) bool {
	for from < end {
		i := strings.IndexByte(text[from:end], '\\')
		if i < 0 {
			return false
		}
		i += from
		// That of a login or a path stands behind a name.
		if (i == 0 || !isAlnumByte(text[i-1])) && i+1 < end && (isASCIILetter(text[i+1]) || text[i+1] == '@') && teXCommandRe.MatchString(text[max(0, i-1):end]) {
			return true
		}
		from = i + 1
	}
	return false
}

var (
	// teXCommandRe is a command by its look: a backslash after no name, and
	// behind it no path.
	teXCommandRe = regexp.MustCompile(`(?:^|[\s{}\[\]$&~^=(])\\(?:[a-mo-qsv-zA-Z@][A-Za-z@]+)(?:[\s{}\[\]*]|\\[A-Za-z@]|$)`)
	teXCommands  = wordSet(`endcsname csname expandafter noexpand or else fi relax string par space begingroup endgroup hbox vbox hfil hfill vfil vfill hskip vskip kern cr crcr noalign hline item begin end def edef gdef xdef let
		futurelet number romannumeral the protect unexpanded detokenize ifx ifnum ifdim ifcase ifmmode ifcat advance multiply divide count dimen skip toks box copy lower raise break penalty newline linebreak pagebreak textbf textit texttt emph
		MessageBreak TableNo Hnewline maketitle label ref cite footnote`)
	// deviceIDRe is the second part of a hardware ID.
	deviceIDRe    = regexp.MustCompile(`^(?i:(?:VEN|DEV|VID|PID|SUBSYS|REV|FUNC|CTLR|CC|CLASS|COL|MI)_[0-9A-F]{2,})|^[A-Z@]{3}[0-9A-F]{4}$|^(?i:SCSI|DISK|CDROM|VOLUME|PRINTENUM|DEFAULT_MONITOR)`)
	codeNameRe    = regexp.MustCompile(`^([a-z]{4,})[A-Z][a-z]`)
	sqlInstanceRe = regexp.MustCompile(`^(?i:(?:MS)?SQL(?:SERVER|EXPRESS|EXP|DEV)?(?:\d{0,4}|\d*_?EXPRESS)|SQLEXPRESS\d*|TCPIP)$`)
	serviceNameRe = regexp.MustCompile(`^(?:svc|srv|sa|adm|sql|app|da|t0|t1)[._-]|[._-](?:svc|adm|admin)$`)
	deviceBuses   = wordSet(`pci pcie usb usb4 hid acpi hdaudio display monitor swd bth bthenum bthhfenum bthle bthledevice bthport usbstor usbprint usbccgp ide scsi storage sw umb pcmcia isapnp eisa lptenum dot4 dot4prt sd sdbus mmc nvme vmbus uefi ucsi intelaudio stornvme
		serenum fdc winusb tap tsprint wsdprintdevice deviceclasses controlset001 controlset currentcontrolset`)
	techWords = wordSet(`sdk jdk jre jvm gcp aws azure vcpkg cmd sql sqlserver mssql mysql netbios api app apps gui cli cpu gpu msvc mfc atl atlmfc crt clr dll exe ide nuget npm java php asp iisexpress get post put head patch delete msbuild cmake mingw
		cygwin msys git svn vsts devenv qt gtk opengl directx dx vulkan shaders fonts tools scripts loot json xml yaml html css js ts py go rust ruby perl net dotnet framework regex`)
)

var (
	camelPartRe = regexp.MustCompile(`[A-Z][a-z]{2,}`)
	// codeNamespaceRe is what stands in front of a namespace in code.
	codeNamespaceRe = regexp.MustCompile(`(?:^|\W)(?:namespace|use|new|extends|implements|instanceof)[ \t]+$`)
	// fileEndRe is a name with the ending of a file. "john.smith" has none.
	fileEndRe = regexp.MustCompile(`(?i)\.(?:exe|dll|sys|com|scr|msi|cpl|ocx|drv|lnk|inf|cab|cat|pdb|lib|obj|so|bin|dat|bat|cmd|ps[12]|psm1|psd1|ps1xml|vb[aes]?|vbs|wsf|hta|js[xmp]?|jse|mjs|ts[xv]?|py[cwd]?|rb|pl|pm|go|rs|lua|sh|bash|[chors]|cc|cpp|cxx|hh|hpp|hxx|inl|rc|def|asm|idl|cs|cshtml|csproj|vb(?:proj|html)|vcxproj|props|targets|sln|resx?|resources|java|jar|class|war|kt|swift|php\d?|phtml|inc|aspx?|as[hcm]x|html?|s?css|less|json|xml|xsd|xslt?|ya?ml|toml|ini|cfg|conf|config|reg|properties|env|txt|log|md|rst|csv|rtf|pdf|docx?|docm|xls[xmb]?|ppt[xm]?|msg|eml|pst|ost|vsdx?|zip|gz|tgz|tar|bz2|xz|7z|rar|iso|img|vhdx?|vmdk|vmx|png|jpe?g|gif|bmp|ico|svg|webp|tiff?|mp[34]|wav|avi|mkv|ttf|sql|db|db3|sqlite3?|mdb|accdb|mdf|ldf|bak|tmp|temp|old|orig|swp|kdbx?|pfx|p12|pem|key|crt|cer|csr|der|pub|ppk|rdp|evtx?|etl|dmp|mdmp|hiv|hive|dit|sav|save|pcap(?:ng)?|cap|nmap|gnmap|nessus|out|lst|list|dic|hash(?:es)?|ntds|yar|yara|mof|admx|adml|pol|aas|theme|manifest|mui|pf|job)$`)
)

// personNames are first and last names that are also in commonWords.
var personNames = wordSet(`aaron abby abe abel ada adam adams adrian agnes alan albert alex alexander alexis alfred ali alice allen allison alma amanda amber amy ana anderson andre andrea andrew andy angel angela
	anita ann anna anne anthony april arnold arthur ash ashley audrey austin baker barbara barry ben benjamin bennett bernard beth betty bill billy blake bob bobby brad bradley brandon brenda brent brett brian brooke
	brooks brown bruce bryan burns butler calvin cameron campbell carl carla carlos carmen carol caroline carter casey catherine cecil chad charles charlie charlotte chase chester chris christian christina christine
	christopher clara clark claude clay clayton clifford clinton cody cole colin collins connor cook cooper corey craig crystal curtis cynthia dale dan dana daniel danny darren dave david davis dawn dean deborah dennis
	derek diana diane diego dominic don donald donna doris dorothy doug douglas drew duncan dustin dwight dylan earl eddie edgar edith edward edwards edwin elaine eleanor elena eli elizabeth ellen elliott ellis emily
	emma eric erica erik erin ernest ethan eugene eva evan evans eve evelyn faith felix fernando fiona fisher florence floyd ford foster frances francis francisco frank franklin fred frederick gabriel gail garcia gary
	gavin gene geoffrey george gerald gilbert gina glen glenn gloria gordon grace graham grant gray green greg gregory guy hall hannah hans harold harper harris harry harvey hazel heather hector heidi helen henry herbert
	herman hill holly hope howard hugh hughes hugo hunter ian ida igor ingrid irene iris isaac isabel ivan ivy jack jackie jackson jacob jade jake james jamie jan jane janet janice jared jasmine jason jasper jay jean jeff
	jeffrey jennifer jenny jeremy jerome jerry jesse jessica jesus jill jim jimmy joan joe joel john johnny johnson jon jonathan jones jordan jorge jose joseph josh joshua joy joyce juan judith judy julia julian julie june
	justin karen karl kate katherine kathleen kathy katie keith kelly ken kennedy kenneth kent kevin kim king kirk klaus kurt kyle lance larry laura lauren laurie lawrence lee leo leon leonard leroy leslie lester lewis liam
	lily linda lisa lloyd logan lois long lopez louis louise lucas lucy luis luke lydia lynn mabel madison marc marcus margaret maria marie marilyn mario marion marjorie mark marshall martha martin martinez marvin mary mason
	matt matthew maurice max maxwell may megan melissa melvin mercedes meredith michael michelle miguel mike mildred miles miller milton miranda mitchell molly monica moore morgan morris moses murphy murray myers nancy
	naomi natalie nathan neil nelson nicholas nick nicole nigel nina noah nora norman oliver olivia omar oscar otto owen page pamela parker pat patricia patrick paul paula pearl pedro peggy penny perry peter peters peterson
	phil philip phillip phillips phoebe phyllis pierre porter powell price rachel ralph ramon randall randy ray raymond rebecca reed regina rex reynolds richard richardson rick ricky riley rita rob robert roberts robertson
	robin robinson rod rodney roger rogers roland roman ron ronald rose ross roy ruby russell ruth ryan sally sam samantha samuel sandra sandy sanders sara sarah scott sean sebastian sergio seth shane shannon sharon shaw
	shawn sheila shelby sherry shirley sidney simon smith sofia sonia sophia sophie spencer stan stanley stella stephanie stephen steve steven stewart stone stuart sue summer susan sylvia tamara tara taylor ted teresa
	terry theodore theresa thomas thompson tiffany tim timothy tina todd tom tommy tony tracy travis trevor troy tyler valerie vera vernon veronica victor victoria vincent viola violet virginia vivian wade walker wallace
	walter wanda ward warren watson wayne wendy wesley white wilbur will william williams willie wilson winston wood woods wright young yvonne zoe`)

// loginProof is how a login is shown to be one.
type loginProof int

const (
	byForm    loginProof = iota // by its own form
	byLabel                     // a label: "User: "
	byCommand                   // a command, or a hash behind it
	byResult                    // "[+] X:"
)

// winLoginLineRe is a login with its password on a line of its own, as
// secretsdump prints that of a service: ACMEBANK\svc_sql:x.
var winLoginLineRe = regexp.MustCompile(`(?m)^[ \t]*([A-Z][A-Z0-9-]{2,14}|(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(\\{1,2})([A-Za-z][A-Za-z0-9._-]{1,63}):([^\s:]{6,128})[ \t]*\r?$`)

// loginLines returns the matches of winLoginLineRe that are logins. The value
// has to look like a password: "SRC\main.c:Line42" is no login.
func loginLines(text string) (out [][]int) {
	if !strings.Contains(text, `\`) {
		return nil
	}
	for _, m := range matchLines(winLoginLineRe, text, linesWith(text, `\`)) {
		dom, user := strings.ToLower(text[m[2]:m[3]]), text[m[6]:m[7]]
		if noWinDomain[dom] || commonWords()[dom] || fileEndRe.MatchString(user) || isFolderName(user) || isWrittenBreak(text, m, byCommand) ||
			!looksLikePassword(text[m[8]:m[9]], false, inSentence) {
			continue
		}
		if strings.Contains(dom, ".") {
			if _, parts, ok := domainReplacement(dom); !ok || filenameCollisionTLDs[parts.suffix] || isBuiltinHost(dom) {
				continue
			}
		}
		out = append(out, m)
	}
	return out
}

func loginLineEndPasswords(text string) (out [][2]int) {
	for _, m := range loginLines(text) {
		out = append(out, [2]int{m[8], m[9]})
	}
	return out
}

type windowsLoginDetector struct{}

func (windowsLoginDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	add := func(start, end int, typ tokenstore.EntityType) {
		out = append(out, simpleDetection(start, end, text[start:end], typ))
	}
	// login adds the parts at m: domain, backslash, user. One that is not
	// proven is known by its form alone.
	login := func(m []int, proven bool) {
		domType, userType := tokenstore.EntityWinDomain, tokenstore.EntityWinUser
		if !proven {
			domType, userType = tokenstore.EntityWinDomainForm, tokenstore.EntityWinUserForm
			n := len(out)
			defer func() {
				for i := n; i < len(out); i++ {
					out[i].loginOf = text[m[2]:m[3]]
				}
			}()
		}
		dom, user := text[m[2]:m[3]], strings.TrimRight(text[m[6]:m[7]], ".-")
		if strings.HasPrefix(dom, tokenstore.TokenWinDomainPrefix) || strings.HasPrefix(user, tokenstore.TokenWinUserPrefix) || ownDomainTokenLabelRe.MatchString(strings.ToLower(dom)) {
			// Partly or wholly placeholders.
			if strings.HasPrefix(user, tokenstore.TokenWinUserPrefix) {
				return
			}
		} else if noWinDomain[strings.ToLower(dom)] {
			return
		} else if !strings.Contains(dom, ".") { // domainDetector has the others
			add(m[2], m[3], domType)
		}
		if user != "" && !commonAccounts[strings.ToLower(user)] {
			add(m[6], m[6]+len(user), userType)
		}
	}
	// The same names come up again and again in a log.
	others := map[[2]string]bool{}
	isOther := func(dom, user string) bool {
		other, ok := others[[2]string{dom, user}]
		if !ok {
			other = isFolderName(user) || isDeviceOrFolder(dom, user)
			others[[2]string{dom, user}] = other
		}
		return other
	}
	if strings.Contains(text, `\`) {
		lines := linesWith(text, `\`)
		for _, w := range winLoginRes {
			find := func() [][]int { return matchLines(w.re, text, lines) }
			if w.lines {
				find = func() [][]int { return w.re.FindAllStringSubmatchIndex(text, -1) }
			}
			for _, m := range find() {
				if m[7] < len(text) && text[m[7]] == '\\' && !endsWritten(text[m[7]:]) || isWrittenBreak(text, m, w.proof) {
					continue // a path goes on
				}
				if strings.ToLower(text[m[2]:m[3]]) == text[m[2]:m[3]] && fileNameRe.MatchString(text[m[6]:m[7]]) && strings.Contains(text[m[0]:m[2]], "path") {
					continue
				}
				login(m, true)
			}
		}
		for _, m := range loginLines(text) {
			login(m, true)
		}
		for _, m := range matchLines(capsLoginRe, text, lines) {
			if user := text[m[6]:m[7]]; standsAsLogin(text, m) && !isOther(text[m[2]:m[3]], user) && !inTeX(text, m) &&
				(!isASCIIUpper(user[0]) || personNames[strings.ToLower(user)] || !codeNamespaceRe.MatchString(text[max(0, m[2]-16):m[2]])) {
				login(m, false)
			} else if user := breakOrUser(text, m); user != "" {
				// "ACMEBANK\nwilson": a login if the domain is a known one.
				dom := text[m[2]:m[3]]
				for _, d := range []Detection{
					simpleDetection(m[2], m[3], dom, tokenstore.EntityWinDomain),
					simpleDetection(m[6], m[6]+len(user), user, tokenstore.EntityWinUser),
				} {
					d.PreserveIfUnknown, d.ofDomain = true, dom
					out = append(out, d)
				}
			}
		}
		for _, m := range matchLines(fqdnLoginRe, text, lines) {
			dom := strings.ToLower(text[m[2]:m[3]])
			if name, tld, _ := cutLast(text[m[2]:m[3]], '.'); strings.ToUpper(tld) == tld && strings.ToUpper(name) != name {
				continue // "Microsoft.NET", a name and no host
			}
			if _, parts, ok := domainReplacement(dom); !ok || filenameCollisionTLDs[parts.suffix] || isBuiltinHost(dom) || !standsAsLogin(text, m) || commonWords()[strings.ToLower(text[m[6]:m[7]])] {
				continue
			}
			login(m, false)
		}
	}
	if strings.Contains(text, "::") {
		for _, m := range netNTLMLoginRe.FindAllStringSubmatchIndex(text, -1) {
			login([]int{m[0], m[1], m[4], m[5], m[3], m[4], m[2], m[3]}, true)
		}
	}
	return out, nil
}

// standsAsLogin reports whether the login at m ends like one, and is not a
// path, a file or an escape.
func standsAsLogin(text string, m []int) bool {
	return endsAsLogin(text, m[7]) && !isWrittenBreak(text, m, byForm) && !fileEndRe.MatchString(strings.TrimRight(text[m[6]:m[7]], ".-"))
}

// endsAsLogin reports whether a login may end at i.
func endsAsLogin(text string, i int) bool {
	return i == len(text) || strings.IndexByte(" \t\r\n\"'`)],;:<|&\\*}!?", text[i]) >= 0 && (text[i] != '\\' || endsWritten(text[i:]))
}

// breakOrUser returns the user name of a login at m that is a written line
// break or tab as easily: "ACMEBANK\nwilson". It returns "" if a line break
// is the better guess: what follows is an everyday word, starts with no
// small letter, or names a field or a file.
func breakOrUser(text string, m []int) string {
	user := strings.TrimRight(text[m[6]:m[7]], ".-")
	if m[5]-m[4] != 1 || user == "" || strings.IndexByte("nrt", user[0]) < 0 || !endsAsLogin(text, m[7]) || fileEndRe.MatchString(user) || noWinDomain[strings.ToLower(text[m[2]:m[3]])] {
		return ""
	}
	rest := user[1:]
	word := rest[:len(rest)-len(strings.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz"))]
	name := personNames[word] && !everydayNames[word]
	if len(word) < 4 && !name || commonWords()[word] && !name || commonAccounts[word] || everydayNames[word] {
		return ""
	}
	if after := strings.TrimLeft(text[m[7]:], " \t"); after != "" && (after[0] == '=' || after[0] == ':' && (len(after) == 1 || after[1] == ' ')) {
		return "" // "\nhostname: x"
	}
	return user
}

// everydayNames are the personNames that are as well words of a sentence.
var everydayNames = wordSet(`april art ash austin baker bill brown burns butler carter chance chase clay cook cooper crystal dale dan dawn dean don drew earl eve faith fisher florence ford foster frank gene glen grace grant gray green
	guy hall harper hazel hill holly hope hunter iris jack jade jasmine jay jean joy june king lance lily long mark marshall mason matt max may mercedes miles miller page parker pat pearl penny perry peter porter price
	ray reed rex rob robin rod roman rose ross ruby sally sam sandy sidney stone sue summer taylor todd violet virginia wade walker ward warren white will wood woods young`)

// endsWritten reports whether rest, from a backslash on, is a written line
// break or quote.
func endsWritten(rest string) bool {
	rest = strings.TrimLeft(rest, `\`)
	return rest != "" && strings.IndexByte(`nrt"'`, rest[0]) >= 0 && (len(rest) == 1 || !isAlnumByte(rest[1]) || rest[0] == '"' || rest[0] == '\'')
}

// isWrittenBreak reports whether the backslash at m is rather that of a line
// break, a tab or another character, as in "ERROR\nfailed", than that of
// ACMEBANK\nwilson. How much that takes depends on what shows the login.
func isWrittenBreak(text string, m []int, proof loginProof) bool {
	dom, user := text[m[2]:m[3]], text[m[6]:m[7]]
	word := commonWords()[strings.ToLower(dom)]
	title := isASCIIUpper(dom[0]) && strings.ToUpper(dom) != dom
	if c := user[0]; c != 'n' && c != 'r' && c != 't' {
		return writtenCharRe.MatchString(user) && (proof <= byLabel || word)
	}
	rest := user[1:] // what follows the break, if it is one
	first := rest[:len(rest)-len(strings.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz"))]
	after := strings.TrimLeft(text[m[7]:], " \t")
	field := after != "" && (after[0] == ':' || after[0] == '=') // "\nrole: x"
	switch proof {
	case byResult:
		// The password follows at once; in "[+] Done\nresults: 5" it does not.
		return word && (title || m[7]+1 >= len(text) || strings.IndexByte(" \t\r\n\"'`\\", text[m[7]+1]) >= 0)
	case byCommand:
		return word && (title || field || commonAccounts[first]) || commonAccounts[strings.ToLower(dom)]
	}
	if word || len(dom) < 4 || first == "" || commonAccounts[first] || field && !strings.HasPrefix(after, ":") || field && len(after) > 1 && after[1] == ' ' {
		return true
	}
	if m[5]-m[4] == 2 || proof == byLabel && strings.ToUpper(dom) == dom {
		return false // JSON doubles the one of a login
	}
	return proof == byForm || len(first) < 4 || commonWords()[first]
}

func isASCIIUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// cutLast cuts s around the last sep.
func cutLast(s string, sep byte) (before, after string, ok bool) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// writtenCharRe is the rest of a "\x00" or "\u00f5".
var writtenCharRe = regexp.MustCompile(`^(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})`)

// isBuiltinHost reports whether a host is on the built-in allow list.
func isBuiltinHost(host string) bool {
	for _, list := range builtinAllowlists {
		for _, re := range list.patterns {
			if re.MatchString(host) {
				return true
			}
		}
	}
	return false
}

// isRareName reports whether a domain or user name can be searched for in
// any text: no word of a language, no product or system user, and not too short.
func isRareName(name string) bool {
	if isProductName(name) || isTypeName(name) || systemUsers[strings.ToLower(name)] {
		return false
	}
	letters := strings.Trim(name, "$")
	return len(letters) >= 4 && !commonWords()[strings.ToLower(letters)] && !commonAccounts[strings.ToLower(letters)] && !noWinDomain[strings.ToLower(letters)] &&
		strings.ContainsFunc(letters, func(r rune) bool { return r < 0x80 && isASCIILetter(byte(r)) })
}
