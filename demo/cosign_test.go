package main

import (
	"crypto"
	"crypto/mldsa"
	"encoding/binary"
	"testing"
)

// TestCheckpointCosignature checks the checkpoint cosignature against
// https://c2sp.org/tlog-cosignature@v1.1.0: the timestamp as an eight-byte,
// big-endian integer, then an ML-DSA-44 signature over a CosignedSubtree
// carrying that timestamp.
func TestCheckpointCosignature(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	cosignerID, ok := TrustAnchorIDFromString("32473.1")
	if !ok {
		t.Fatal("bad cosigner ID")
	}
	logID, ok := TrustAnchorIDFromString("32473.1.0.1")
	if !ok {
		t.Fatal("bad log ID")
	}
	cosigner := &Cosigner{
		Version:            VersionPlants07,
		ID:                 cosignerID,
		SignatureAlgorithm: SignatureAlgorithmMLDSA44,
		Signer:             priv,
		SignerOpts:         crypto.Hash(0),
	}
	var hash HashValue
	for i := range hash {
		hash[i] = byte(i)
	}
	const size, timestamp = 10, 1790000000

	cosig, err := cosigner.SignCheckpoint(logID, size, timestamp, &hash)
	if err != nil {
		t.Fatal(err)
	}
	if len(cosig) <= 8 || binary.BigEndian.Uint64(cosig[:8]) != timestamp {
		t.Fatalf("cosignature does not start with the timestamp %d", timestamp)
	}
	msg, err := cosignedMessage(VersionPlants07, cosignerID, logID, timestamp, 0, size, &hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(priv.PublicKey(), msg, cosig[8:], nil); err != nil {
		t.Errorf("signature does not verify over the timestamped message: %v", err)
	}
	// The timestamp is signed: the same signature does not verify over the
	// subtree cosignature's message, whose timestamp is zero.
	msg0, err := cosignedMessage(VersionPlants07, cosignerID, logID, 0, 0, size, &hash)
	if err != nil {
		t.Fatal(err)
	}
	if mldsa.Verify(priv.PublicKey(), msg0, cosig[8:], nil) == nil {
		t.Error("signature unexpectedly verifies with a zero timestamp")
	}

	// Subtree cosignatures, as in certificates, are unchanged: no timestamp.
	sig, err := cosigner.Sign(logID, 0, size, &hash)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := NewCosignerPublic(VersionPlants07, cosignerID, SignatureAlgorithmMLDSA44, priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(logID, 0, size, &hash, sig); err != nil {
		t.Errorf("subtree cosignature does not verify: %v", err)
	}

	// Only a checkpoint, starting at zero, has a timestamp.
	if _, err := cosignedMessage(VersionPlants07, cosignerID, logID, timestamp, 2, 4, &hash); err == nil {
		t.Error("timestamped message for a subtree not starting at zero")
	}
}

// TestCrossHashSubtreeLabelSeparation demonstrates why subtree/v1\n\0 must be
// bound strictly to SHA-256: a single-leaf subtree [k, k+1) carries an empty
// inclusion proof, so an H1 consistency-only witness signing an arbitrary 32-byte
// leaf digest under a shared label produces a valid signature for an H2 verifier
// unless the label cryptographically separates tree hash functions.
func TestCrossHashSubtreeLabelSeparation(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	cosignerID, _ := TrustAnchorIDFromString("32473.2")
	logID, _ := TrustAnchorIDFromString("32473.1.0.1")
	cosigner := &Cosigner{
		Version:            VersionPlants07,
		ID:                 cosignerID,
		SignatureAlgorithm: SignatureAlgorithmMLDSA44,
		Signer:             priv,
		SignerOpts:         crypto.Hash(0),
	}

	// Attacker precomputes an H2 (alternate 32-byte hash) leaf hash and places
	// that 32-byte value at index k=4 inside an H1 tree; a consistency-only H1
	// witness only hashes interior nodes and signs [4, 5) with subtree_hash = h2Leaf.
	var h2Leaf HashValue
	for i := range h2Leaf {
		h2Leaf[i] = byte(0xa0 + i)
	}
	sig, err := cosigner.Sign(logID, 4, 5, &h2Leaf)
	if err != nil {
		t.Fatal(err)
	}

	// Under the shared label "subtree/v1\n\0", an H2 verifier checks the exact
	// same CosignedSubtree bytes and accepts the H1 witness signature.
	sharedMsg, err := cosignedMessage(VersionPlants07, cosignerID, logID, 0, 4, 5, &h2Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(priv.PublicKey(), sharedMsg, sig, nil); err != nil {
		t.Fatalf("expected shared-label verification to succeed (demonstrating confusion): %v", err)
	}

	// Freezing "subtree/v1\n\0" to SHA-256 and assigning a distinct label
	// (e.g. "subtree-h2/v1\n\0") makes cross-hash signature reuse fail cleanly.
	distinctLabelMsg := append([]byte("subtree-h2/v1\n\x00"), sharedMsg[len("subtree/v1\n\x00"):]...)
	if mldsa.Verify(priv.PublicKey(), distinctLabelMsg, sig, nil) == nil {
		t.Fatal("distinct-label verifier unexpectedly accepted SHA-256 witness signature")
	}
}
