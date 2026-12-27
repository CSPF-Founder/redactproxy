// Package tokenstore provides a persistent, process-local, bidirectional
// mapping between real sensitive values (domains, IPs, emails, phone
// numbers) and fake token values, backed by bbolt with a full in-memory
// mirror for zero-disk-I/O lookups on the hot path.
package tokenstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// EntityType identifies the category of a real value, which determines how
// its token is generated and formatted.
type EntityType string

const (
	// EntityDomain tokens identify an organization (a registrable
	// domain, effective TLD+1). Shared across every subdomain and every
	// email address at that organization, so "ns1.", "portal.", and
	// "admin@" all resolve to the same org-token; see the redact
	// package's domain-splitting logic for why.
	EntityDomain EntityType = "domain"
	// EntityIPNetwork tokens identify an IPv4 /24 network (the first
	// three octets), NOT a whole address. Shared across every host in
	// that network, so two real addresses in the same /24 also share the
	// same fake /24: their tokens differ only in the last octet, which
	// is preserved from the real address, exactly like an IPv4 analogue
	// of subdomain-label preservation; see the redact package's IPv4
	// detector for why.
	EntityIPNetwork EntityType = "ip_network"
	// EntityIPv6Network tokens identify an IPv6 /64 network (the first
	// four groups / 64 bits); the interface ID (last 64 bits) is
	// preserved from the real address the same way.
	EntityIPv6Network EntityType = "ipv6_network"
	// EntityEmailLocal tokens identify one mailbox's local part alone
	// (the piece before "@"), independent of EntityDomain. An email
	// address is redacted as (local-part token) + "@" + (shared
	// org-token) + "." + (real, preserved suffix).
	EntityEmailLocal EntityType = "email_local"
	// EntityPhone tokens identify a NANP-shaped (US/Canada) phone number.
	EntityPhone EntityType = "phone"
	// EntityIntlPhone tokens identify a non-NANP international phone
	// number's subscriber portion. The real country calling code is NOT
	// part of the stored real value's identity; it's preserved
	// literally in the output text (see redact.intlPhoneDetector),
	// exactly like a domain's public suffix, so Claude retains the
	// number's country/region context.
	EntityIntlPhone EntityType = "intl_phone"
	// EntityJWT tokens identify a whole JSON Web Token (all three
	// dot-separated segments) found in text: fully opaque, no internal
	// structure preserved, since a JWT's payload is exactly the kind of
	// thing that must never reach the model.
	EntityJWT EntityType = "jwt"
	// EntityBearerToken tokens identify an opaque bearer/API token
	// following an "Authorization: Bearer " (or similar) header; the
	// literal word "Bearer" is left untouched; only the token value
	// itself is redacted. JWT-shaped bearer tokens are claimed by
	// EntityJWT instead (see redact.bearerDetector), so this is only for
	// non-JWT opaque tokens.
	EntityBearerToken EntityType = "bearer_token"
	// EntityAWSKey tokens identify an AWS access key ID
	// (AKIA/ASIA-prefixed, 20 chars total).
	EntityAWSKey EntityType = "aws_key"
	// EntityAWSSecretKey tokens identify an AWS secret access key (40
	// base64-alphabet characters, keyword-anchored the same way password
	// hashes are (see redact.awsSecretKeyRe's doc comment), since the
	// value itself has no fixed prefix to detect on its own, unlike the
	// key ID it's always paired with. The actual authentication material
	// for an AWS credential pair, not just an identifier.
	EntityAWSSecretKey EntityType = "aws_secret_key"
	// EntityPEMKey tokens identify a whole PEM-armored private key block
	// (BEGIN...END), replaced wholesale with a fake PEM-shaped block;
	// there's no internal structure worth preserving, just enough shape
	// to remain visually recognizable as "a private key was here".
	EntityPEMKey EntityType = "pem_key"
	// EntityMAC tokens identify a colon-separated MAC address, replaced
	// with another locally-administered-range address (the "02" leading
	// octet, IEEE 802's bit for "not a real, globally-assigned OUI") so
	// it can never collide with or be mistaken for a real vendor OUI.
	EntityMAC EntityType = "mac"
	// EntityAadhaar tokens identify an Indian Aadhaar number (12 digits,
	// Verhoeff-checksum validated).
	EntityAadhaar EntityType = "aadhaar"
	// EntityPAN tokens identify an Indian PAN (Permanent Account Number,
	// 10-character alphanumeric with a constrained holder-type letter).
	EntityPAN EntityType = "pan"
	// EntityCard, EntityIBAN and EntitySSN tokens stand for a payment card
	// number, a bank account number and a US social security number. Like
	// a phone number's, they are written with the number's separators.
	// CardType and IBANType give the length.
	EntityCard EntityType = "card"
	EntityIBAN EntityType = "iban"
	EntitySSN  EntityType = "ssn"
	// EntityWinDomain and EntityWinUser tokens stand for the two parts of a
	// Windows login, "ACMEBANK\jdoe".
	EntityWinDomain EntityType = "windows_domain"
	EntityWinUser   EntityType = "windows_user"
	// EntityWinDomainForm and EntityWinUserForm are the same for a login
	// known by its form alone. They become the types above, and keep their
	// tokens, once the value is stored as one of those; see provenTypes.
	EntityWinDomainForm EntityType = "windows_domain_form"
	EntityWinUserForm   EntityType = "windows_user_form"
	// EntityTenant tokens stand for the client's name in its address at a
	// provider ("acmebank.sharepoint.com"). They look like a block entry's.
	EntityTenant EntityType = "tenant"
	// EntityIPv6Host tokens stand for the last 64 bits of an IPv6 address,
	// unless they are short or made from a MAC address, whose token they
	// take then.
	EntityIPv6Host EntityType = "ipv6_host"

	// The entity types below all identify a vendor-specific credential:
	// fully opaque, whole-secret tokens rather than structure-preserving
	// ones, since there's no substructure in any of these worth exposing
	// to Claude the way a domain suffix or IP network prefix is.
	EntityGitHubToken     EntityType = "github_token"
	EntityGitLabToken     EntityType = "gitlab_token"
	EntitySlackToken      EntityType = "slack_token"
	EntitySlackWebhook    EntityType = "slack_webhook"
	EntityStripeKey       EntityType = "stripe_key"
	EntityGoogleAPIKey    EntityType = "google_api_key"
	EntityNPMToken        EntityType = "npm_token"
	EntityConnString      EntityType = "conn_string"
	EntityTwilioSID       EntityType = "twilio_sid"
	EntitySendGridKey     EntityType = "sendgrid_key"
	EntityDigitalOcean    EntityType = "digitalocean_token"
	EntityCloudflare      EntityType = "cloudflare_token"
	EntityAzureStorageKey EntityType = "azure_storage_key"
	EntityArtifactory     EntityType = "artifactory_token"
	EntityDockerHub       EntityType = "dockerhub_token"
	EntityCircleCI        EntityType = "circleci_token"
	EntityTerraform       EntityType = "terraform_token"
	EntitySnyk            EntityType = "snyk_token"
	EntityBitbucket       EntityType = "bitbucket_password"
	EntityVault           EntityType = "vault_token"
	EntityOpenAI          EntityType = "openai_key"
	EntityAnthropicKey    EntityType = "anthropic_key"
	EntityRazorpay        EntityType = "razorpay_key"
	// EntityItsdangerousToken tokens identify a Flask itsdangerous-signed
	// token (payload.timestamp.signature, 3 dot-separated base64url
	// segments, same shape as a JWT but without the "eyJ" JSON-header
	// prefix, since itsdangerous's payload isn't JSON). Only claimed when
	// a nearby keyword (csrf_token=, session=, itsdangerous) provides
	// real evidence this is actually a signed token; see
	// redact.itsdangerousDetector for why a keyword-anchored gate was
	// chosen over broadening JWT-shape matching itself.
	EntityItsdangerousToken EntityType = "itsdangerous_token"
	// EntityPasswordHash tokens identify a bare cryptographic password
	// hash (MD5/NTLM/SHA-1/SHA-256, or an Impacket secretsdump-style
	// LM:NT pair): fully opaque, no structure preserved, same as a JWT
	// or PEM key. Deliberately narrow: a bare hex string this length is
	// exactly the shape of an ordinary git commit SHA (40 chars) or file
	// checksum, both of which appear constantly in unremarkable tool
	// output, so redact.hashDetector only claims one either via a
	// hash-type keyword nearby (ntlm, md5, sha1, sha256, "nt hash", ...)
	// or the secretsdump "LMHASH:NTHASH:::" triple-colon line shape,
	// never a bare hex string with no such context.
	EntityPasswordHash EntityType = "password_hash"
	// EntityCustomBlock tokens identify a value matched by a user-
	// supplied block-list entry (exact string or regex) rather than any
	// built-in detector, e.g. a customer name variant added via the
	// setup wizard, or a project codename an operator adds manually.
	// Fully opaque, same as any other secret-shaped entity: there's no
	// structure worth preserving since the value could be anything.
	EntityCustomBlock EntityType = "custom_block"
	// EntityADMachineAccount tokens identify a $-suffixed Active
	// Directory machine/computer account name (e.g. "WORKSTATION01$")
	// found in the same secretsdump.py/pwdump line shape as a password
	// hash pair; see redact.machineAccountSecretsdumpRe. Deliberately
	// scoped to ONLY $-suffixed names, never ordinary human usernames on
	// the same line: a trailing "$" is a hard, unambiguous AD naming
	// convention, while a bare username is prose-shaped free text (the
	// same deferred general-NER problem as any other name).
	EntityADMachineAccount EntityType = "ad_machine_account"
	// EntityGPPCPassword tokens identify a Group Policy Preferences
	// "cpassword" XML attribute value: a base64, AES-256-CBC
	// "encrypted" password that is, in practice, exactly as sensitive as
	// a plaintext password: Microsoft published the fixed AES key used
	// for every GPP cpassword value in MS-GPPREF, so any real-world
	// GPP-password-cracking tool decrypts it directly with that same
	// published key. Fully opaque, same as any other secret-shaped
	// entity.
	EntityGPPCPassword EntityType = "gpp_cpassword"
	// EntityPassword tokens identify a plaintext password labeled by a
	// password-like key in config, JSON, env or tool output
	// (DB_PASSWORD=..., "password": "...", login: x password: y). Fully
	// opaque: a password has no structure worth preserving.
	EntityPassword EntityType = "password"
)

var (
	bucketRealToToken = []byte("r2t")
	bucketTokenToReal = []byte("t2r")
	bucketMeta        = []byte("meta")
	bucketCounters    = []byte("counters")
	// bucketSpans persists the wire-span set spanTrie serves from memory
	// (see spans.go); without this, a proxy restart mid-engagement would
	// silently lose streaming-safety coverage for every credential minted
	// before the restart, since SafeFlushPoint would have no way to know
	// they exist until re-tokenized in a fresh request.
	bucketSpans = []byte("spans")
)

type entityMeta struct {
	EntityType EntityType `json:"entity_type"`
	FirstSeen  time.Time  `json:"first_seen"`
	// NameAlone is set on an email address whose name was given to the
	// agent without the rest; see NoteNameAlone.
	NameAlone bool `json:"name_alone,omitempty"`
}

// Store is the bidirectional real<->token mapping. A Store owns its bbolt
// file exclusively (single-writer) and is safe for concurrent use from
// multiple goroutines within the owning process.
type Store struct {
	db *bolt.DB

	mu         sync.RWMutex
	real2token map[string]string
	token2real map[string]string

	adds atomic.Uint64 // see AddCount
	// deletes counts successful Delete calls; see DeleteCount.
	deletes atomic.Uint64

	// labelOnly holds every stored real value whose entity type is in
	// labelOnlyTypes, mapped to that type; labelOnlyVer counts changes to
	// it. Guarded by mu like the maps above. See LabelOnlyValues.
	labelOnly    map[string]EntityType
	labelOnlyVer atomic.Uint64
	// forms holds the values of a type yet to be proven; see provenTypes.
	forms map[string]EntityType

	// owners holds the stored domains and email addresses in the order they
	// were seen; hostNames and mailNames find them by name. See names.go.
	owners               []owner
	hostNames, mailNames map[string][]string
	namesAlone           map[string]bool // by address; see NoteNameAlone

	// extendedIPv4 is whether new IPv4 network tokens may come from
	// 240.x.y once 198.18.0.0/15 is full; see SetExtendedIPv4Pool.
	extendedIPv4 atomic.Bool

	// spanTrie backs RegisterSpan/SafeFlushPoint/AlreadyTokenizedSpans
	// (see spans.go) and carries its own lock, deliberately separate
	// from mu: span registration and the real/token maps are independent
	// concerns, and neither's methods call into the other's, so sharing
	// one lock would only add contention with no correctness benefit.
	// It is also the sole record of which spans are registered; there is
	// deliberately no membership set beside it, since a second structure
	// is a second thing to keep in sync (see RegisterSpan's doc comment).
	spanTrie *spanTrie
}

// Open opens (creating if necessary) the token store at path and loads its
// full contents into memory.
func Open(path string) (*Store, error) {
	db, err := openFile(path)
	if err != nil {
		return nil, err
	}

	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketRealToToken, bucketTokenToReal, bucketMeta, bucketCounters, bucketSpans, bucketReplies} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return fmt.Errorf("create bucket %s: %w", b, err)
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close() // returning the bucket-creation error
		return nil, err
	}

	s := &Store{
		db:         db,
		real2token: make(map[string]string),
		token2real: make(map[string]string),
		spanTrie:   newSpanTrie(),
	}

	if err := s.loadAll(); err != nil {
		_ = db.Close() // returning the load error
		return nil, err
	}

	return s, nil
}

// IsLockTimeout reports whether err is Open failing because another
// process already holds this same tokens.db open. bbolt allows only one
// writer at a time, so Open blocks for its configured Timeout (5s) then
// returns this specific error, distinct from every other way Open can
// fail (a corrupted/invalid file, a permission error, a bad path, ...).
// Callers use this to show "the proxy is already running for this
// engagement" only when that's actually the diagnosis; that hint is
// actively misleading for a genuinely corrupted tokens.db, which needs a
// completely different fix.
func IsLockTimeout(err error) bool {
	// bolterrors, not the bolt.ErrTimeout alias: bbolt deprecated the
	// top-level aliases in favour of its own errors package, and a
	// deprecated alias is exactly the kind of thing that gets removed in
	// a later major version, silently taking this check (and with it the
	// "another proxy is already running" diagnosis) with it.
	return errors.Is(err, bolterrors.ErrTimeout)
}

// longKeyPrefix marks a key that stands for a value too long to be one:
// bbolt takes keys of up to 32 KB, and a file sent as base64 is longer.
// The value itself is then only in bucketTokenToReal.
const longKeyPrefix = "\x00sha256:"

// keyOf returns the key real is stored under in bucketRealToToken and
// bucketMeta.
func keyOf(real string) []byte {
	if len(real) <= bolt.MaxKeySize {
		return []byte(real)
	}
	sum := sha256.Sum256([]byte(real))
	return append([]byte(longKeyPrefix), hex.EncodeToString(sum[:])...)
}

// realOf returns the value stored under key, which belongs to token.
func realOf(tx *bolt.Tx, key []byte, token string) string {
	if bytes.HasPrefix(key, []byte(longKeyPrefix)) {
		if real := tx.Bucket(bucketTokenToReal).Get([]byte(token)); real != nil {
			return string(real)
		}
	}
	return string(key)
}

func (s *Store) loadAll() error {
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketRealToToken)
		if err := b.ForEach(func(k, v []byte) error {
			token := string(v)
			real := realOf(tx, k, token)
			s.real2token[real] = token
			s.token2real[token] = real
			return nil
		}); err != nil {
			return err
		}

		type seenOwner struct {
			owner
			at time.Time
		}
		var owners []seenOwner
		if err := tx.Bucket(bucketMeta).ForEach(func(k, v []byte) error {
			var meta entityMeta
			if json.Unmarshal(v, &meta) == nil {
				s.noteLabelOnly(realOf(tx, k, string(b.Get(k))), meta.EntityType)
				s.noteForm(realOf(tx, k, string(b.Get(k))), meta.EntityType)
				if meta.NameAlone {
					s.keepNameAlone(string(k))
				}
				if meta.EntityType == EntityDomain || meta.EntityType == EntityEmailLocal {
					owners = append(owners, seenOwner{owner{realOf(tx, k, string(b.Get(k))), meta.EntityType}, meta.FirstSeen})
				}
			}
			return nil
		}); err != nil {
			return err
		}
		slices.SortStableFunc(owners, func(a, b seenOwner) int { return a.at.Compare(b.at) })
		for _, o := range owners {
			s.noteOwner(o.real, o.typ)
		}

		spans := tx.Bucket(bucketSpans)
		return spans.ForEach(func(k, _ []byte) error {
			s.spanTrie.insert(string(k))
			return nil
		})
	})
}

// Close closes the underlying database file.
func (s *Store) Close() error {
	return s.db.Close()
}

// LookupToken returns the existing token for a real value, if one has
// already been minted. It never creates one.
func (s *Store) LookupToken(real string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tok, ok := s.real2token[real]
	return tok, ok
}

// LookupReal returns the real value behind a token, if known. It never
// creates one; an unrecognized token is passed through unchanged by
// callers.
func (s *Store) LookupReal(token string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	real, ok := s.token2real[token]
	return real, ok
}

// GetOrCreateToken returns the token for real, minting and persisting a new
// one if this is the first time real has been seen. Safe for concurrent use.
func (s *Store) GetOrCreateToken(real string, et EntityType) (string, error) {
	if tok, ok := s.LookupToken(real); ok {
		return tok, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Re-check under the write lock: another goroutine may have created
	// this entry between our RUnlock above and this Lock.
	if tok, ok := s.real2token[real]; ok {
		return tok, nil
	}

	var token string
	err := s.db.Update(func(tx *bolt.Tx) error {
		var genErr error
		token, genErr = nextToken(tx, et, s.token2real, s.ipNetworkLimit())
		if genErr != nil {
			return genErr
		}

		meta := entityMeta{EntityType: et.Base(), FirstSeen: time.Now().UTC()}
		metaBytes, err := json.Marshal(meta)
		if err != nil {
			return err
		}

		if err := tx.Bucket(bucketRealToToken).Put(keyOf(real), []byte(token)); err != nil {
			return err
		}
		if err := tx.Bucket(bucketTokenToReal).Put([]byte(token), []byte(real)); err != nil {
			return err
		}
		return tx.Bucket(bucketMeta).Put(keyOf(real), metaBytes)
	})
	if err != nil {
		return "", fmt.Errorf("create token for %s: %w", et, err)
	}

	s.adds.Add(1)
	s.real2token[real] = token
	s.token2real[token] = real
	s.noteLabelOnly(real, et)
	s.noteForm(real, et)
	s.noteOwner(real, et)
	return token, nil
}

// labelOnlyTypes are the entity types detected only by the label next to
// the value -- "password: X", "Authorization: Bearer X", a keyword such
// as client_secret -- rather than by a shape of their own. Once such a
// value has been redacted, the operator sees it restored in Claude's
// reply, and Claude Code sends that reply back as history on every later
// request, often with the label no longer next to it ("the password is
// X"). Detection alone would then let it through. LabelOnlyValues lets
// the engine search for these values wherever they appear.
var labelOnlyTypes = map[EntityType]bool{
	EntityPassword:          true,
	EntityPasswordHash:      true,
	EntityBearerToken:       true,
	EntityAWSSecretKey:      true,
	EntityGPPCPassword:      true,
	EntityBitbucket:         true,
	EntityItsdangerousToken: true,
	EntitySSN:               true,
	EntityWinDomain:         true,
	EntityWinUser:           true,
	EntityTenant:            true,
	EntityConnString:        true, // by the URL or the "Server=" around it
}

// provenTypes gives, for a type of a value that has yet to be proven, the
// type it is stored under once it is.
var provenTypes = map[EntityType]EntityType{EntityWinDomainForm: EntityWinDomain, EntityWinUserForm: EntityWinUser}

// noteForm records real if et is such a type. Callers hold mu or are still
// single-threaded.
func (s *Store) noteForm(real string, et EntityType) {
	if _, ok := provenTypes[et]; !ok {
		return
	}
	if s.forms == nil {
		s.forms = map[string]EntityType{}
	}
	s.forms[real] = et
}

// prove gives real the type et if it is stored as one yet to be proven.
func (s *Store) prove(real string, et EntityType) error {
	et = et.Base()
	s.mu.RLock()
	form, ok := s.forms[real]
	s.mu.RUnlock()
	if !ok || provenTypes[form] != et && !labelOnlyTypes[et] { // a password as well proves it
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.forms[real]; !ok {
		return nil
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta)
		var meta entityMeta
		if err := json.Unmarshal(b.Get(keyOf(real)), &meta); err != nil {
			return err
		}
		meta.EntityType = et
		data, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		return b.Put(keyOf(real), data)
	})
	if err != nil {
		return fmt.Errorf("mark %s as proven: %w", et, err)
	}
	delete(s.forms, real)
	s.adds.Add(1)
	s.noteLabelOnly(real, et)
	return nil
}

// LabelOnlyType returns the type of real if it is of a label-only type.
func (s *Store) LabelOnlyType(real string) (EntityType, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	et, ok := s.labelOnly[real]
	return et, ok
}

// noteLabelOnly records real if et is a label-only type. Callers hold mu
// or are still single-threaded (loadAll).
func (s *Store) noteLabelOnly(real string, et EntityType) {
	et = et.Base()
	if !labelOnlyTypes[et] {
		return
	}
	if s.labelOnly == nil {
		s.labelOnly = map[string]EntityType{}
	}
	if _, ok := s.labelOnly[real]; ok {
		return
	}
	s.labelOnly[real] = et
	s.labelOnlyVer.Add(1)
}

// LabelOnlyValues returns every stored value of a label-only type (see
// labelOnlyTypes) with its type, and a version that changes whenever the
// set does, so a caller can cache whatever it builds from the set.
func (s *Store) LabelOnlyValues() (map[string]EntityType, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]EntityType, len(s.labelOnly))
	for k, v := range s.labelOnly {
		out[k] = v
	}
	return out, s.labelOnlyVer.Load()
}

// LabelOnlyVersion is LabelOnlyValues' version alone, without copying the
// set.
func (s *Store) LabelOnlyVersion() uint64 {
	return s.labelOnlyVer.Load()
}

// Entry describes one real<->token mapping and its metadata: the unit
// List returns and Delete removes, for admin/CLI-path inspection of an
// engagement's token store (see `redactproxy tokens show`/`remove`).
type Entry struct {
	Real       string
	Token      string
	EntityType EntityType
	FirstSeen  time.Time
}

// List returns every mapping currently in the store, oldest first. This
// is an admin/CLI-path operation, not part of the request hot path, and it
// reads directly from bbolt rather than the in-memory mirror, since
// FirstSeen (kept only in the meta bucket) is needed alongside the
// value and token.
func (s *Store) List() ([]Entry, error) {
	var entries []Entry
	err := s.db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bucketMeta)
		r2t := tx.Bucket(bucketRealToToken)
		return meta.ForEach(func(k, v []byte) error {
			var m entityMeta
			if err := json.Unmarshal(v, &m); err != nil {
				return fmt.Errorf("decode meta for %q: %w", k, err)
			}
			token := string(r2t.Get(k))
			entries = append(entries, Entry{
				Real:       realOf(tx, k, token),
				Token:      token,
				EntityType: m.EntityType,
				FirstSeen:  m.FirstSeen,
			})
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("list entries: %w", err)
	}
	slices.SortStableFunc(entries, func(a, b Entry) int { return a.FirstSeen.Compare(b.FirstSeen) })
	return entries, nil
}

// ReadEntries is List for the store at path, without a change to the file
// and without waiting for a proxy that has it open; see IsLockTimeout.
func ReadEntries(path string) ([]Entry, error) {
	db, err := openFileWith(path, &bolt.Options{Timeout: 300 * time.Millisecond, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }() // nothing was written
	return (&Store{db: db}).List()
}

// Delete removes real's mapping entirely (from disk and the in-memory
// mirror) so a false-positive tokenization can be undone. Reports
// false if real had no mapping to remove. The next time the same real
// value is seen, GetOrCreateToken mints a FRESH token for it rather than
// reusing the deleted one, since a stale token left resolvable while
// everything that already saw the old one is out in the world would
// only cause confusion.
func (s *Store) Delete(real string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	token, ok := s.real2token[real]
	if !ok {
		return false, nil
	}

	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(bucketRealToToken).Delete(keyOf(real)); err != nil {
			return err
		}
		if err := tx.Bucket(bucketTokenToReal).Delete([]byte(token)); err != nil {
			return err
		}
		return tx.Bucket(bucketMeta).Delete(keyOf(real))
	})
	if err != nil {
		return false, fmt.Errorf("delete %q: %w", real, err)
	}

	delete(s.real2token, real)
	delete(s.token2real, token)
	delete(s.forms, real)
	s.forgetOwner(real)
	if s.namesAlone[real] {
		delete(s.namesAlone, real)
		s.labelOnlyVer.Add(1)
	}
	if _, ok := s.labelOnly[real]; ok {
		delete(s.labelOnly, real)
		s.labelOnlyVer.Add(1)
	}
	s.deletes.Add(1)
	return true, nil
}

// SetExtendedIPv4Pool chooses what happens when an engagement has used
// all 512 network tokens in 198.18.0.0/15: off (the default), the next
// new network fails closed; on, tokens continue in 240.x.y. It only
// governs minting. Tokens already stored, from either range, keep
// resolving in both directions whatever this is set to.
func (s *Store) SetExtendedIPv4Pool(on bool) {
	s.extendedIPv4.Store(on)
}

func (s *Store) ipNetworkLimit() uint32 {
	if s.extendedIPv4.Load() {
		return ExtendedIPNetworks
	}
	return DefaultIPNetworks
}

// AddCount changes whenever a mapping is added. A text tokenized before
// may then come out differently: a value left readable as long as it was
// unknown is known now.
func (s *Store) AddCount() uint64 { return s.adds.Load() }

// DeleteCount reports how many mappings have been deleted from this
// store since it was opened. It only ever grows. Anything that caches
// tokenized text has to treat a change here as invalidating its cache: a
// cached output can still contain the deleted token, which no longer
// detokenizes, so the model's reply would reach the operator with a
// placeholder in it.
func (s *Store) DeleteCount() uint64 {
	return s.deletes.Load()
}
