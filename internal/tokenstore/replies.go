package tokenstore

import (
	"crypto/sha256"
	"encoding/json"

	bolt "go.etcd.io/bbolt"
)

// bucketReplies holds what the model wrote, for the parts of its replies
// that hiding their values again would not give back; see redact's
// replies.go. Older versions do not know it and leave it alone. Values are
// in it only as the model saw them: as placeholders.
var bucketReplies = []byte("replies")

// Reply is one saved part of a reply.
type Reply struct {
	Original string `json:"o"`
	// Hidden is Original with its values hidden, as of when it was saved,
	// if that is another text: the model can write a value of its own.
	Hidden string `json:"h,omitempty"`
}

func replyKey(signature, restored string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(signature)) // a hash takes everything
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(restored))
	return h.Sum(nil)
}

// SaveReply saves r as the original of restored, the text the agent got.
// One already saved is kept, unless replace says it no longer holds.
func (s *Store) SaveReply(signature, restored string, r Reply, replace func(old Reply) bool) error {
	key := replyKey(signature, restored)
	if old, ok := s.lookupReply(key); ok && (replace == nil || !replace(old)) {
		return nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketReplies).Put(key, data) })
}

// LookupReply returns what is saved for a text the agent sent back.
func (s *Store) LookupReply(signature, restored string) (Reply, bool) {
	return s.lookupReply(replyKey(signature, restored))
}

func (s *Store) lookupReply(key []byte) (r Reply, ok bool) {
	_ = s.db.View(func(tx *bolt.Tx) error { // fails only on a closed store, which has nothing
		if data := tx.Bucket(bucketReplies).Get(key); data != nil {
			ok = json.Unmarshal(data, &r) == nil
		}
		return nil
	})
	return r, ok
}
