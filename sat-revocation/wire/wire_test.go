package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSignedRootTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r := SignedRoot{Epoch: "e1", Seq: 15, Root: "abc", LastRevoke: 12, Time: 1}
	r.Sign(priv)
	if !r.Verify(pub) {
		t.Fatal("valid signature rejected")
	}
	for name, mod := range map[string]func(*SignedRoot){
		"seq":   func(x *SignedRoot) { x.Seq = 14 }, // replaying an older sequence number
		"root":  func(x *SignedRoot) { x.Root = "abd" },
		"epoch": func(x *SignedRoot) { x.Epoch = "e2" },
		// hiding a revocation from a member that jumps over updates
		"last_revoke": func(x *SignedRoot) { x.LastRevoke = 11 },
		"time":        func(x *SignedRoot) { x.Time = 2 },
		"sig":         func(x *SignedRoot) { x.Sig = append([]byte{}, x.Sig[:63]...) },
	} {
		c := r
		c.Sig = append([]byte{}, r.Sig...)
		mod(&c)
		if c.Verify(pub) {
			t.Errorf("tampered %s accepted", name)
		}
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if r.Verify(other) {
		t.Error("signature accepted under another Leader key")
	}
}

func TestRegisterDigestBindsLeafAndTime(t *testing.T) {
	a := RegisterDigest("leaf", 1)
	if a == RegisterDigest("leaf", 2) || a == RegisterDigest("leaf2", 1) {
		t.Fatal("digest must change with leaf and timestamp")
	}
}
