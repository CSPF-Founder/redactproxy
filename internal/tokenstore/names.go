package tokenstore

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// Parts of a stored value that name its owner elsewhere too: the "acmebank"
// of the domain "acmebank.com", in "acmebank.sharepoint.com", and the
// "jane.roe" of an address, in "/home/jane.roe".

// owner is a stored domain or email address.
type owner struct {
	real string
	typ  EntityType
}

// noteOwner records real if it is one. Callers hold mu or are still
// single-threaded.
func (s *Store) noteOwner(real string, et EntityType) {
	if et != EntityDomain && (et != EntityEmailLocal || !strings.Contains(real, "@")) {
		return
	}
	if s.indexOwner(owner{real, et}) {
		s.owners = append(s.owners, owner{real, et})
	}
}

// indexOwner reports whether o was not in the index before.
func (s *Store) indexOwner(o owner) bool {
	if s.hostNames == nil {
		s.hostNames, s.mailNames = map[string][]string{}, map[string][]string{}
	}
	index := s.hostNames
	name, _, _ := strings.Cut(o.real, ".")
	if o.typ == EntityEmailLocal {
		index, name = s.mailNames, o.real[:strings.LastIndexByte(o.real, '@')]
	}
	if slices.Contains(index[name], o.real) {
		return false
	}
	index[name] = append(index[name], o.real)
	return true
}

// forgetOwner takes real out again. Callers hold mu.
func (s *Store) forgetOwner(real string) {
	n := len(s.owners)
	s.owners = slices.DeleteFunc(s.owners, func(o owner) bool { return o.real == real })
	if len(s.owners) == n {
		return
	}
	s.hostNames, s.mailNames = nil, nil
	for _, o := range s.owners {
		s.indexOwner(o)
	}
}

// DomainsNamed returns the stored domains whose first label is name, in
// small letters, the first one seen first.
func (s *Store) DomainsNamed(name string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.hostNames[name])
}

// AddressesOf returns the stored email addresses with name in front of the
// "@", in the same order.
func (s *Store) AddressesOf(name string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.mailNames[name])
}

// NoteNameAlone records that the agent was given the name of a stored email
// address on its own: a tool's output may bring it back that way. It changes
// what LabelOnlyVersion counts.
func (s *Store) NoteNameAlone(address string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.real2token[address]; !ok || s.namesAlone[address] {
		return nil
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta)
		var meta entityMeta
		if err := json.Unmarshal(b.Get(keyOf(address)), &meta); err != nil {
			return err
		}
		meta.NameAlone = true
		data, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		return b.Put(keyOf(address), data)
	})
	if err != nil {
		return fmt.Errorf("note the name of an address: %w", err)
	}
	s.keepNameAlone(address)
	return nil
}

// keepNameAlone is for callers that hold mu or are still single-threaded.
func (s *Store) keepNameAlone(address string) {
	if s.namesAlone == nil {
		s.namesAlone = map[string]bool{}
	}
	s.namesAlone[address] = true
	s.labelOnlyVer.Add(1)
}

// NamesAlone returns the names noted with NoteNameAlone.
func (s *Store) NamesAlone() (names []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for address := range s.namesAlone {
		names = append(names, address[:strings.LastIndexByte(address, '@')])
	}
	return names
}
