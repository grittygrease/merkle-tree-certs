package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"
)

func makeTestMTCSetup(t *testing.T) (*CAConfig, *Cosigner, *Cosigner, *x509.Certificate, *StaticMerkleTree, []*EntryConfig) {
	t.Helper()
	caID, _ := TrustAnchorIDFromString("32473.1")
	w1ID, _ := TrustAnchorIDFromString("32473.2")

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, w1Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafSPKI, err := x509.MarshalPKIXPublicKey(leafPub)
	if err != nil {
		t.Fatal(err)
	}

	caCosigner := &Cosigner{
		Version:            VersionPlants07,
		ID:                 caID,
		SignatureAlgorithm: SignatureAlgorithmEd25519,
		Signer:             caPriv,
		SignerOpts:         crypto.Hash(0),
	}
	w1Cosigner := &Cosigner{
		Version:            VersionPlants07,
		ID:                 w1ID,
		SignatureAlgorithm: SignatureAlgorithmEd25519,
		Signer:             w1Priv,
		SignerOpts:         crypto.Hash(0),
	}

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	isCA := true
	caCfg := &CAConfig{
		Version:   VersionPlants07,
		ID:        caID,
		LogNumber: 1,
		CACert: CACertConfig{
			CertConfigBase: CertConfigBase{
				NotBefore: now,
				NotAfter:  now.Add(365 * 24 * time.Hour),
				KeyUsage:  KeyUsageConfig(x509.KeyUsageCertSign),
				IsCA:      &isCA,
			},
			MinSerial: SerialConfig{Log: 1, Index: 0},
			MaxSerial: SerialConfig{Log: 1, Index: 1000},
		},
	}

	e0 := &EntryConfig{
		PublicKey: leafSPKI,
		CertConfigBase: CertConfigBase{
			NotBefore: now,
			NotAfter:  now.Add(7 * 24 * time.Hour),
			DNSNames:  []string{"good.example"},
		},
	}
	// Oversized entry: reconstructed MTCLogEntry exceeds 65,535 bytes.
	var bigSANs []string
	for i := range 2200 {
		bigSANs = append(bigSANs, fmt.Sprintf("host-%04d.%s.example", i, strings.Repeat("a", 15)))
	}
	eBig := &EntryConfig{
		PublicKey: leafSPKI,
		CertConfigBase: CertConfigBase{
			NotBefore: now,
			NotAfter:  now.Add(7 * 24 * time.Hour),
			DNSNames:  bigSANs,
		},
	}

	raw0, err := MarshalTBSCertificateLogEntry(VersionPlants07, caID, e0)
	if err != nil {
		t.Fatal(err)
	}
	rawBig, err := MarshalTBSCertificateLogEntry(VersionPlants07, caID, eBig)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawBig) <= 65535 {
		t.Fatalf("expected oversized log entry > 65535 bytes, got %d", len(rawBig))
	}

	tree := NewStaticMerkleTree([][]byte{raw0, rawBig})
	caDER, err := CreateCACertificate(caCfg, caCosigner)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCfg, caCosigner, w1Cosigner, caCert, tree, []*EntryConfig{e0, eBig}
}

func makeTestPolicy(t *testing.T, caCert *x509.Certificate, w1 *Cosigner) *Policy {
	t.Helper()
	w1SPKI, err := x509.MarshalPKIXPublicKey(w1.Signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	pol := &Policy{Version: VersionPlants07}
	if err := pol.AddCA(caCert); err != nil {
		t.Fatal(err)
	}
	if err := pol.AddCosigner(w1.ID, w1.SignatureAlgorithm, w1SPKI); err != nil {
		t.Fatal(err)
	}
	if err := pol.RequireCosignersForAllCAs(w1.ID.String()); err != nil {
		t.Fatal(err)
	}
	return pol
}

func TestVerifyMTCProofRejectsOversizedEntry(t *testing.T) {
	caCfg, caCosigner, w1Cosigner, caCert, tree, entries := makeTestMTCSetup(t)
	pol := makeTestPolicy(t, caCert, w1Cosigner)

	goodDER, err := CreateCertificate(caCfg, tree, []*Cosigner{caCosigner, w1Cosigner}, entries[0], &CertificateConfig{}, 0, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	goodCert, err := x509.ParseCertificate(goodDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMTCProof(goodCert, pol); err != nil {
		t.Fatalf("valid cert rejected: %v", err)
	}

	bigDER, err := CreateCertificate(caCfg, tree, []*Cosigner{caCosigner, w1Cosigner}, entries[1], &CertificateConfig{}, 1, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	bigCert, err := x509.ParseCertificate(bigDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMTCProof(bigCert, pol); err == nil {
		t.Fatal("oversized MTCLogEntry (>65535 bytes) was unexpectedly accepted")
	}
}

func TestParseMTCProofRejectsNonCanonicalCosignerID(t *testing.T) {
	caCfg, caCosigner, w1Cosigner, caCert, tree, entries := makeTestMTCSetup(t)
	pol := makeTestPolicy(t, caCert, w1Cosigner)

	// Non-minimal RELATIVE-OID encoding with leading 0x80 continuation byte.
	nonMinimalID := TrustAnchorID{0x80, 0x01}
	certBadOID, err := CreateCertificate(caCfg, tree, []*Cosigner{caCosigner, w1Cosigner}, entries[0], &CertificateConfig{
		ExtraCosignatures: []Cosignature{{CosignerID: nonMinimalID, Signature: []byte{0x01}}},
	}, 0, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	parsedBadOID, err := x509.ParseCertificate(certBadOID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMTCProof(parsedBadOID, pol); err == nil {
		t.Fatal("non-minimal RELATIVE-OID cosigner_id (leading 0x80) was accepted")
	}

	// Oversized 64-byte TrustAnchorID exceeds draft-ietf-tls-trust-anchor-ids 32-byte cap
	// and overflows CosignedSubtree's 1-byte cosigner_name length prefix (271 > 255).
	longID := make(TrustAnchorID, 64)
	for i := range longID {
		longID[i] = 0x7f
	}
	certLongID, err := CreateCertificate(caCfg, tree, []*Cosigner{caCosigner, w1Cosigner}, entries[0], &CertificateConfig{
		ExtraCosignatures: []Cosignature{{CosignerID: longID, Signature: []byte{0x01}}},
	}, 0, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	parsedLongID, err := x509.ParseCertificate(certLongID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMTCProof(parsedLongID, pol); err == nil {
		t.Fatal("64-byte TrustAnchorID cosigner_id was accepted")
	}
}

func TestFlushTrustedSubtreesOnPolicyChange(t *testing.T) {
	caCfg, _, w1Cosigner, caCert, tree, entries := makeTestMTCSetup(t)
	pol := makeTestPolicy(t, caCert, w1Cosigner)

	stHash, err := SubtreeHash(tree, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	pol.CAs[caCfg.ID.String()].TrustedSubtrees = append(
		pol.CAs[caCfg.ID.String()].TrustedSubtrees,
		TrustedSubtree{Log: 1, Start: 0, End: 2, Hash: stHash},
	)

	// Signature-free landmark-relative cert verifies while cached subtree is active.
	lmDER, err := CreateCertificate(caCfg, tree, nil, entries[0], &CertificateConfig{}, 0, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	lmCert, err := x509.ParseCertificate(lmDER)
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyMTCProof(lmCert, pol)
	if err != nil || !res.TrustedSubtree {
		t.Fatalf("expected cached landmark cert to pass before flush, err=%v", err)
	}

	// After policy change, flushing cached trusted subtrees forces re-validation.
	pol.FlushTrustedSubtrees()
	if _, err := VerifyMTCProof(lmCert, pol); err == nil {
		t.Fatal("stale landmark cert unexpectedly passed after FlushTrustedSubtrees")
	}
}
