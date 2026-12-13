package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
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

// TestCosignatureWireEncodingAndMLDSAContext confirms that Section 5.3.3 must
// normatively specify wire encodings and FIPS 204 context strings:
// 1. ML-DSA-44 with empty ctx verifies, whereas a named ctx fails.
// 2. ECDSA P-256 ASN.1 DER verifies, whereas mathematically valid P1363 r||s fails.
// 3. Pure Ed25519 verifies, whereas Ed25519ph fails.
func TestCosignatureWireEncodingAndMLDSAContext(t *testing.T) {
	cosignerID, _ := TrustAnchorIDFromString("32473.9")
	logID, _ := TrustAnchorIDFromString("32473.1.0.1")
	var hash HashValue
	for i := range hash {
		hash[i] = byte(i + 1)
	}
	msg, err := cosignedMessage(VersionPlants07, cosignerID, logID, 0, 0, 3, &hash)
	if err != nil {
		t.Fatal(err)
	}

	// 1. ML-DSA-44: ctx="" vs ctx="mtc-subtree/v1".
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mlSigEmpty, err := mlPriv.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	mlPub, err := NewCosignerPublic(VersionPlants07, cosignerID, SignatureAlgorithmMLDSA44, mlPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := mlPub.Verify(logID, 0, 3, &hash, mlSigEmpty); err != nil {
		t.Fatalf("pure ML-DSA-44 (ctx=\"\") failed: %v", err)
	}
	if err := mldsa.Verify(mlPriv.PublicKey(), msg, mlSigEmpty, &mldsa.Options{Context: "mtc-subtree/v1"}); err == nil {
		t.Fatal("ML-DSA-44 signature unexpectedly verified under named context")
	}

	// 2. ECDSA P-256: ASN.1 DER vs mathematically valid IEEE P1363 r||s (64 bytes).
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(msg)
	ecDER, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	r, s, err := ecdsa.Sign(rand.Reader, ecPriv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(&ecPriv.PublicKey, digest[:], r, s) {
		t.Fatal("P1363 (r, s) failed direct math verification")
	}
	ecP1363 := make([]byte, 64)
	r.FillBytes(ecP1363[:32])
	s.FillBytes(ecP1363[32:])
	ecPub, err := NewCosignerPublic(VersionPlants07, cosignerID, SignatureAlgorithmP256WithSHA256, &ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := ecPub.Verify(logID, 0, 3, &hash, ecDER); err != nil {
		t.Fatalf("ECDSA ASN.1 DER signature failed: %v", err)
	}
	if err := ecPub.Verify(logID, 0, 3, &hash, ecP1363); err == nil {
		t.Fatal("ECDSA P1363 r||s signature unexpectedly verified as ASN.1 DER")
	}

	// 3. Ed25519: pure Ed25519 vs Ed25519ph.
	edPubKey, edPrivKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPure := ed25519.Sign(edPrivKey, msg)
	msgPrehash := sha512.Sum512(msg)
	edPH, err := edPrivKey.Sign(rand.Reader, msgPrehash[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := NewCosignerPublic(VersionPlants07, cosignerID, SignatureAlgorithmEd25519, edPubKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := edPub.Verify(logID, 0, 3, &hash, edPure); err != nil {
		t.Fatalf("pure Ed25519 signature failed: %v", err)
	}
	if err := edPub.Verify(logID, 0, 3, &hash, edPH); err == nil {
		t.Fatal("Ed25519ph signature unexpectedly verified as pure Ed25519")
	}
}
