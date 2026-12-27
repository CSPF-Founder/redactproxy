package redact

// CategorizedDetector pairs a Detector with the stable identifiers used
// to select it for selective enable/disable (see FilterDetectors) and in
// any reporting/config surface built on top of this package:
// "category.subcategory" (e.g. "cloud.aws") is the on-the-wire name.
// Description is a one-line, human-readable summary of what this
// detector catches, the single source of truth rules.Config's
// self-documenting "categories" section (see rules.EnsureAllCategories)
// pulls from, so a saved rules.json never has to duplicate or drift
// from this text.
//
// Once assigned, treat a Category/Subcategory rename as a breaking
// change: anything outside this package (a saved config file, a CLI
// flag someone scripted) may already refer to it by name.
type CategorizedDetector struct {
	Detector
	Category    string
	Subcategory string
	Description string
}

// Name returns the "category.subcategory" identifier for this detector.
func (c CategorizedDetector) Name() string {
	return c.Category + "." + c.Subcategory
}

// DefaultCategorizedDetectors returns the standard regex-based detector
// set with category metadata attached. This is the source of truth;
// DefaultDetectors and FilterDetectors are both built from it.
func DefaultCategorizedDetectors() []CategorizedDetector {
	return []CategorizedDetector{
		{emailDetector{}, "contact", "email", "Email addresses. At Gmail, Outlook and similar the name is replaced and the domain stays."},
		{domainDetector{}, "network", "domain", "Domain names and hostnames, bare or embedded in a URL, or written as an LDAP name (DC=corp,DC=acmebank,DC=com)."},
		{bareHostDetector{}, "network", "internal_host", "Internal hostnames with no dot (appdbnode02), when they contain a digit and stand as the host of a URL or before a port after \"@\"."},
		{ipv4Detector{}, "network", "ipv4", "IPv4 addresses."},
		{ipv6Detector{}, "network", "ipv6", "IPv6 addresses."},
		{macDetector{}, "network", "mac", "MAC addresses, with colons or dashes. Cisco's form (0050.56a1.b2c3) only next to a word such as mac or arpa, or once the address is known."},
		{phoneDetector{}, "contact", "phone", "NANP-shaped (US/Canada) phone numbers, without separators only when written with +1 (+14155550100)."},
		{intlPhoneDetector{}, "contact", "intl_phone", "Non-NANP international phone numbers, and UK numbers without +44 next to a word such as tel or mobile."},
		{jwtDetector, "secrets", "jwt", "JSON Web Tokens (JWTs)."},
		{bearerDetector{}, "secrets", "bearer_token", "Opaque Bearer/API tokens and HTTP Basic credentials following an Authorization header, and application secrets by their names (JWT_SECRET, ENCRYPTION_KEY, refresh_token, machineKey)."},
		{pemKeyDetector{}, "secrets", "pem_key", "PEM-armored private key blocks, also with the end cut off, and the private lines of a PuTTY key file."},
		{connStringDetector{}, "secrets", "connection_string", "Database/service connection strings with embedded credentials."},
		{itsdangerousDetector{}, "secrets", "itsdangerous_token", "Flask itsdangerous-signed tokens (session/CSRF tokens), and Django sessions: the stored data and the session key."},
		{sessionCookieDetector{}, "secrets", "session_cookie", "Session cookie values after a well-known cookie name (JSESSIONID=, PHPSESSID=, connect.sid=, sessionid=, ..._session=), CSRF tokens (X-CSRF-Token, XSRF-TOKEN, csrfmiddlewaretoken, __RequestVerificationToken) and X-Amz-Security-Token."},
		{passwordDetector{}, "secrets", "password", "Plaintext passwords labeled by a password-like key (DB_PASSWORD=..., \"password\": \"...\", password: ...), and unlabeled ones where a known tool or format puts them: a netexec login line ([+] DOMAIN\\user:pass), -p on evil-winrm, netexec and similar tools, an Impacket target (domain/user:pass@host), sshpass -p, <password>...</password>, and key=\"DbPassword\" value=\"...\". Also the formats of curl -u, mysql -p, xfreerdp and rdesktop, cmdkey, net use, smbclient and other Samba tools (-U user%pass), ConvertTo-SecureString, wp-config.php, .netrc, .pgpass (on PostgreSQL ports), Oracle JDBC URLs, ipsec.secrets, Cisco type 7, SNMP community names, saved Wi-Fi keys, Windows autologon, LSA secrets from secretsdump, otpauth URLs, Jenkins secrets and Docker logins, and those in the output or options of LAPS, kerbrute, hydra, Metasploit, mimikatz, net user, psexec, schtasks, Redis and the OpenLDAP tools (ldapsearch -w)."},
		{hashDetector{}, "secrets", "password_hash", "Password hashes (MD5/NTLM/SHA-1/SHA-256), only when labeled by a nearby keyword, in an LM:NT pair, after a pass-the-hash flag (-H, -hashes) after DOMAIN\\user:, NetNTLMv1/v2 responses (user::DOMAIN:...), and crypt(3) hashes ($2b$, $1$, $5$, $6$, $y$, $argon2, $apr1$, $P$, $krb5tgs$, $DCC2$, MySQL, SQL Server, Cisco 8 and 9, SCRAM). Also NT hashes and Kerberos keys as Rubeus and mimikatz print or take them. A cracked password written after a hash, as hashcat --show writes it (hash:password, an NT/MD5 hash alone on its line included), is replaced too."},
		{adMachineAccountDetector, "windows_ad", "machine_account", "$-suffixed Active Directory machine/computer account names (e.g. \"WORKSTATION01$\") in a secretsdump.py/pwdump line."},
		{windowsLoginDetector{}, "windows_ad", "login", "The domain and user name of a Windows login (ACMEBANK\\jdoe), and both on their own once a tool, a label, a password or a hash proves that it is one. Names that are the same everywhere (administrator, NT AUTHORITY) stay readable."},
		{gppCPasswordDetector, "windows_ad", "gpp_cpassword", "Group Policy Preferences \"cpassword\" values, which anyone can decrypt: Microsoft published the AES key in its MS-GPPREF specification."},
		{aadhaarDetector{}, "india_pii", "aadhaar", "Indian Aadhaar numbers (12 digits, with a valid check digit). Without spaces only near the word Aadhaar or UID."},
		{panDetector{}, "india_pii", "pan", "Indian PAN numbers (Permanent Account Number, 10-character alphanumeric)."},
		{cardDetector{}, "financial", "card", "Payment card numbers: a known issuer's prefix and length, and a valid check digit (Luhn)."},
		{ibanDetector{}, "financial", "iban", "Bank account numbers (IBAN) with valid check digits."},
		{ssnDetector{}, "us_pii", "ssn", "US social security numbers next to a label such as SSN, and everywhere after that."},
		{githubTokenDetector, "vcs", "github", "GitHub personal access / OAuth tokens."},
		{gitlabTokenDetector, "vcs", "gitlab", "GitLab tokens: personal, project and group access tokens, and deploy, runner, CI job, trigger and other tokens."},
		{bitbucketDetector, "vcs", "bitbucket", "Bitbucket app passwords/tokens."},
		{slackTokenDetector, "collab", "slack_token", "Slack API tokens."},
		{slackWebhookDetector, "collab", "slack_webhook", "Slack incoming webhook URLs."},
		{stripeKeyDetector, "payments", "stripe", "Stripe API keys, live and test, and webhook signing secrets (whsec_)."},
		{razorpayDetector, "payments", "razorpay", "Razorpay API keys, live and test."},
		{openAIDetector, "ai_providers", "openai", "OpenAI API keys."},
		{anthropicKeyDetector, "ai_providers", "anthropic", "Anthropic API keys."},
		{awsKeyDetector{}, "cloud", "aws", "AWS access key IDs (AKIA/ASIA-prefixed) and secret access keys (the 40-char value, when labeled by a nearby keyword like aws_secret_access_key)."},
		{digitalOceanDetector, "cloud", "digitalocean", "DigitalOcean API tokens."},
		{cloudflareDetector, "cloud", "cloudflare", "Cloudflare API tokens."},
		{azureStorageKeyDetector, "cloud", "azure_storage_key", "Azure Storage account keys."},
		{artifactoryDetector, "cloud", "artifactory", "JFrog Artifactory API tokens."},
		{dockerHubDetector, "cloud", "dockerhub", "Docker Hub access tokens."},
		{googleAPIKeyDetector, "cloud", "google_api_key", "Google API keys."},
		{circleCIDetector, "cicd", "circleci", "CircleCI API tokens, personal and project."},
		{terraformDetector, "cicd", "terraform", "Terraform Cloud/Enterprise API tokens."},
		{snykDetector, "cicd", "snyk", "Snyk API tokens."},
		{vaultDetector, "cicd", "vault", "HashiCorp Vault tokens."},
		{twilioSIDDetector, "comms", "twilio", "Twilio account SIDs and API key SIDs."},
		{sendGridKeyDetector, "comms", "sendgrid", "SendGrid API keys."},
		{npmTokenDetector, "packages", "npm", "npm access tokens."},
		{vendorKeyDetector{}, "secrets", "vendor_keys", "Other vendor-prefixed keys: Google OAuth, Hugging Face, Shopify, PyPI, Databricks, Slack app, Telegram and Discord bot tokens, Microsoft Entra client secrets, and the signature of an Azure SAS URL."},
		{base64Detector{}, CategoryEncoded, SubcategoryBase64, "Base64 text of 24 characters or more (also base64url, wrapped lines and PowerShell -EncodedCommand) that holds anything the other categories or your block entries would replace. The whole piece becomes one placeholder."},
	}
}

// DefaultCategorizedDetectorsWithForcedDomains is DefaultCategorizedDetectors,
// except the domain detector treats every registrable domain in
// forceAsDomain as a real domain even where it would otherwise be skipped
// as a likely filename mention (see filenameCollisionTLDs/
// looksLikeBareFilename in detector.go). forceAsDomain is meant to be
// populated from an engagement's own rules.json block entries that are
// exactly a bare registrable domain (see rules.Compiled.ForcedDomains,
// DomainRegistrablePart), so an operator's own client domain gets the
// same structure-preserving domain token everywhere it appears
// (bare, with a subdomain, in an email, in a URL), not just an opaque
// block-list token for the one literal form they typed in. A nil or
// empty map behaves identically to DefaultCategorizedDetectors.
func DefaultCategorizedDetectorsWithForcedDomains(forceAsDomain map[string]bool) []CategorizedDetector {
	all := DefaultCategorizedDetectors()
	for i := range all {
		if all[i].Category == "network" && all[i].Subcategory == "domain" {
			all[i].Detector = domainDetector{forceAsDomain: forceAsDomain}
		}
	}
	return all
}

// FilterDetectors returns the Detector for every entry in all whose
// Category or "Category.Subcategory" is NOT in disabled: disabling a
// bare category (e.g. "cloud") drops every subcategory under it;
// disabling "cloud.aws" drops only that one. Order is preserved from
// all. Disabling allowlist.version_numbers (or the bare allowlist) makes
// the IPv4 detector redact address-shaped versions too.
func FilterDetectors(all []CategorizedDetector, disabled map[string]bool) []Detector {
	redactVersions := disabled[CategoryAllowlist] || disabled[CategoryAllowlist+"."+SubcategoryVersionNumbers]
	out := make([]Detector, 0, len(all))
	for _, c := range all {
		if disabled[c.Category] || disabled[c.Name()] {
			continue
		}
		if _, ok := c.Detector.(ipv4Detector); ok && redactVersions {
			c.Detector = ipv4Detector{redactVersions: true}
		}
		out = append(out, c.Detector)
	}
	return out
}

// CategoryInfo describes one category/subcategory for a config-editing
// surface (rules.Config's self-documenting "categories" section),
// deliberately not CategorizedDetector itself, since not every category
// this package exposes is backed by a Detector (the allowlist.*
// pseudo-categories in wellknown.go are exceptions, not detectors; see
// CategoryAllowlist's doc comment). Name returns the same
// "category.subcategory" (or bare "category" if Subcategory is empty)
// identifier CategorizedDetector.Name does.
type CategoryInfo struct {
	Category    string
	Subcategory string
	Description string
	// Warning is non-empty only for categories where disabling has a
	// counter-intuitive direction or effect worth calling out explicitly,
	// currently just the allowlist.* exceptions, where "disable"
	// means MORE gets redacted, not less.
	Warning string
}

func (c CategoryInfo) Name() string {
	if c.Subcategory == "" {
		return c.Category
	}
	return c.Category + "." + c.Subcategory
}

// AllCategoryInfo returns every category/subcategory this package
// exposes for a config-editing surface to enumerate: every built-in
// detector (from DefaultCategorizedDetectors) plus the two allowlist.*
// exceptions (from wellknown.go), which aren't detectors but need the
// same enable/disable identity for the same reason (see
// CategoryAllowlist's doc comment). This is the single source
// rules.Config.EnsureAllCategories reconciles a saved rules.json
// against. New entries here show up in existing files automatically
// the next time they're loaded, and anything removed here is pruned
// the same way.
func AllCategoryInfo() []CategoryInfo {
	detectors := DefaultCategorizedDetectors()
	out := make([]CategoryInfo, 0, len(detectors)+len(builtinAllowlists))
	for _, c := range detectors {
		info := CategoryInfo{Category: c.Category, Subcategory: c.Subcategory, Description: c.Description}
		if _, ok := c.Detector.(base64Detector); ok {
			info.Warning = "When disabled: " + Base64Warning
		}
		out = append(out, info)
	}
	out = append(out,
		CategoryInfo{
			Category:    CategoryAllowlist,
			Subcategory: SubcategoryWellKnownPlatforms,
			Description: "Exempts well-known public dev platforms (github.com, npmjs.com, pastebin.com, stackoverflow.com, etc.) from redaction; see wellknown.go's wellKnownPlatformDomains for the full list.",
			Warning:     "Disabling this makes MORE get redacted, not less: Claude will see tokens instead of recognizing common platforms it otherwise understands natively (e.g. \"this is GitHub, I can use the gh CLI\"). Most engagements should leave this enabled.",
		},
		CategoryInfo{
			Category:    CategoryAllowlist,
			Subcategory: SubcategorySecurityTestingServices,
			Description: "Exempts out-of-band/security-testing callback services (burpcollaborator.net, interact.sh, webhook.site, etc.) from redaction; these are the tester's OWN tooling, never the client's.",
			Warning:     "Disabling this makes MORE get redacted, not less: Claude will see tokens instead of recognizing OOB callback domains it otherwise understands natively (e.g. \"this is a Burp Collaborator domain, likely an SSRF/RCE test\"). Most engagements should leave this enabled.",
		},
		CategoryInfo{
			Category:    CategoryAllowlist,
			Subcategory: SubcategoryWebInfrastructure,
			Description: "Exempts common third-party CDN/font/analytics/widget hosts (jsdelivr.net, googletagmanager.com, clarity.ms, recaptcha.net, etc.) from redaction; these are embedded on almost any scanned website, client's or not, and carry no client-identifying information in the hostname itself. See wellknown.go's webInfrastructureDomains for the full list and what's deliberately excluded (customer-subdomain SaaS platforms like Zendesk/Okta, where the hostname itself is often the finding).",
			Warning:     "Disabling this makes MORE get redacted, not less: Claude will see tokens instead of recognizing common CDN/analytics domains it otherwise understands natively (e.g. \"this is Google Tag Manager, not client infrastructure\"). Most engagements should leave this enabled.",
		},
		CategoryInfo{
			Category:    CategoryAllowlist,
			Subcategory: SubcategoryThirdPartySaaS,
			Description: "Exempts specific third-party vendor products a client's own site actively integrates with (razorpay.com, zoho.in, engati.ai, etc.) from redaction; see wellknown.go's thirdPartySaaSDomains for the full list. This is a weaker judgment call than the other allowlist categories, since seeing one of these DOES reveal something about the client's tech stack, just not the client's identity. It's kept as its own toggleable category for exactly that reason.",
			Warning:     "Disabling this makes MORE get redacted, not less: Claude will see tokens instead of recognizing these vendor domains natively. Consider disabling this specific category (rather than the whole allowlist) for an engagement where even tech-stack fingerprinting should stay hidden.",
		},
		CategoryInfo{
			Category:    CategoryAllowlist,
			Subcategory: SubcategoryVersionNumbers,
			Description: "Keeps a version number shaped like an IPv4 address readable (Oracle 11.2.0.4, WebLogic 10.3.6.0) when the words around it mark it as a version (\"version\", \"<=\", \"fixed in\", \"and earlier\"; \"before\"/\"through\"/\"up to\" only on a line about versions or vulnerabilities), so CVE matching still works. Still redacted once the same /24 shows up as a real address in the session.",
			Warning:     "Disabling this makes MORE get redacted, not less: address-shaped versions turn into placeholders and the model can no longer match them to CVEs.",
		},
	)
	return out
}
