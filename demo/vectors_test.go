package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"slices"
	"testing"
	"time"
)

// These tests reproduce the accumulated test vectors from the "Subtree Test
// Vectors" appendix. For trees of sizes up to 130, they fold the output of each
// subtree algorithm over every valid input into a single rolling SHA-256, which
// is compared against the value published in the draft.

const subtreeVectorMax = 130

// subtreeVectorTree builds the tree D used by the test vectors, with leaf values
// d[0] = 0x00, d[1] = 0x01, and so on.
func subtreeVectorTree() *StaticMerkleTree {
	entries := make([][]byte, subtreeVectorMax)
	for i := range entries {
		entries[i] = []byte{byte(i)}
	}
	return NewStaticMerkleTree(entries)
}

// writeProofLine writes prefix followed by, for each hash in the concatenated
// proof, a space and the hash's hexadecimal encoding, then a newline. An empty
// proof contributes no hashes and so leaves no trailing space.
func writeProofLine(w io.Writer, prefix string, proof []byte) {
	io.WriteString(w, prefix)
	for off := 0; off < len(proof); off += HashSize {
		fmt.Fprintf(w, " %x", proof[off:off+HashSize])
	}
	io.WriteString(w, "\n")
}

func TestSubtreeHashVectors(t *testing.T) {
	tree := subtreeVectorTree()
	h := sha256.New()
	for end := uint64(0); end <= subtreeVectorMax; end++ {
		for start := uint64(0); start <= end; start++ {
			if !IsValidSubtree(start, end) {
				continue
			}
			subtreeHash, err := SubtreeHash(tree, start, end)
			if err != nil {
				t.Fatalf("SubtreeHash(%d, %d): %v", start, end, err)
			}
			fmt.Fprintf(h, "[%d, %d) %x\n", start, end, subtreeHash[:])
		}
	}
	const want = "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
		t.Errorf("subtree hash vector = %s, want %s", got, want)
	}
}

func TestSubtreeInclusionProofVectors(t *testing.T) {
	tree := subtreeVectorTree()
	h := sha256.New()
	for end := uint64(0); end <= subtreeVectorMax; end++ {
		for start := uint64(0); start <= end; start++ {
			if !IsValidSubtree(start, end) {
				continue
			}
			subtreeHash, err := SubtreeHash(tree, start, end)
			if err != nil {
				t.Fatalf("SubtreeHash(%d, %d): %v", start, end, err)
			}
			for index := start; index < end; index++ {
				proof, err := SubtreeInclusionProof(tree, index, start, end)
				if err != nil {
					t.Fatalf("SubtreeInclusionProof(%d, %d, %d): %v", index, start, end, err)
				}
				writeProofLine(h, fmt.Sprintf("%d [%d, %d)", index, start, end), proof)

				entryHash := HashLeaf([]byte{byte(index)})
				got, err := EvaluateSubtreeInclusionProof(index, start, end, &entryHash, proof)
				if err != nil {
					t.Errorf("EvaluateSubtreeInclusionProof(%d, %d, %d): %v", index, start, end, err)
				} else if got != subtreeHash {
					t.Errorf("EvaluateSubtreeInclusionProof(%d, %d, %d) = %x, want %x", index, start, end, got, subtreeHash)
				}

				if len(proof) > 0 {
					if _, err := EvaluateSubtreeInclusionProof(index, start, end, &entryHash, proof[:len(proof)-1]); err == nil {
						t.Errorf("EvaluateSubtreeInclusionProof(%d, %d, %d) unexpectedly succeeded with proof truncated by one byte", index, start, end)
					}
				}
				if len(proof) >= HashSize {
					if _, err := EvaluateSubtreeInclusionProof(index, start, end, &entryHash, proof[:len(proof)-HashSize]); err == nil {
						t.Errorf("EvaluateSubtreeInclusionProof(%d, %d, %d) unexpectedly succeeded with proof truncated by a full hash", index, start, end)
					}
				}

				extendedByte := slices.Concat(proof, []byte{0})
				if _, err := EvaluateSubtreeInclusionProof(index, start, end, &entryHash, extendedByte); err == nil {
					t.Errorf("EvaluateSubtreeInclusionProof(%d, %d, %d) unexpectedly succeeded with proof extended by one byte", index, start, end)
				}

				extendedHash := slices.Concat(proof, make([]byte, HashSize))
				if _, err := EvaluateSubtreeInclusionProof(index, start, end, &entryHash, extendedHash); err == nil {
					t.Errorf("EvaluateSubtreeInclusionProof(%d, %d, %d) unexpectedly succeeded with proof extended by a full hash", index, start, end)
				}
			}
		}
	}
	const want = "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
		t.Errorf("subtree inclusion proof vector = %s, want %s", got, want)
	}
}

func TestSubtreeConsistencyProofVectors(t *testing.T) {
	tree := subtreeVectorTree()
	h := sha256.New()
	for n := uint64(0); n <= subtreeVectorMax; n++ {
		for end := uint64(0); end <= n; end++ {
			for start := uint64(0); start <= end; start++ {
				if !IsValidSubtree(start, end) {
					continue
				}
				proof, err := SubtreeConsistencyProof(tree, start, end, n)
				if err != nil {
					t.Fatalf("SubtreeConsistencyProof(%d, %d, %d): %v", start, end, n, err)
				}
				writeProofLine(h, fmt.Sprintf("[%d, %d) %d", start, end, n), proof)
			}
		}
	}
	const want = "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
		t.Errorf("subtree consistency proof vector = %s, want %s", got, want)
	}
}

func TestEfficientCoveringSubtreeVectors(t *testing.T) {
	h := sha256.New()
	for end := uint64(0); end <= subtreeVectorMax; end++ {
		for start := uint64(0); start <= end; start++ {
			start1, end1, start2, end2, err := SubtreesForInterval(start, end)
			if err != nil {
				t.Fatalf("SubtreesForInterval(%d, %d): %v", start, end, err)
			}
			fmt.Fprintf(h, "[%d, %d) [%d, %d)\n", start1, end1, start2, end2)
		}
	}
	const want = "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
		t.Errorf("efficient covering subtree vector = %s, want %s", got, want)
	}
}

func TestEndToEndWireVector(t *testing.T) {
	// Deterministic Ed25519 keys for reproducible end-to-end wire test vectors.
	caSeed := sha256.Sum256([]byte("mtc-e2e-vector-ca"))
	w1Seed := sha256.Sum256([]byte("mtc-e2e-vector-witness-1"))
	leafSeed := sha256.Sum256([]byte("mtc-e2e-vector-leaf-0"))
	caPriv := ed25519.NewKeyFromSeed(caSeed[:])
	w1Priv := ed25519.NewKeyFromSeed(w1Seed[:])
	leafPriv := ed25519.NewKeyFromSeed(leafSeed[:])

	caID, _ := TrustAnchorIDFromString("32473.1")
	w1ID, _ := TrustAnchorIDFromString("32473.2")
	logID := LogID(VersionPlants07, caID, 1)

	leafSPKI, err := x509.MarshalPKIXPublicKey(leafPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	w1SPKI, err := x509.MarshalPKIXPublicKey(w1Priv.Public())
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

	nb := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	isCA := true
	caCfg := &CAConfig{
		Version:   VersionPlants07,
		ID:        caID,
		LogNumber: 1,
		CACert: CACertConfig{
			CertConfigBase: CertConfigBase{
				NotBefore: nb,
				NotAfter:  nb.Add(365 * 24 * time.Hour),
				KeyUsage:  KeyUsageConfig(x509.KeyUsageCertSign),
				IsCA:      &isCA,
			},
			MinSerial: SerialConfig{Log: 1, Index: 0},
			MaxSerial: SerialConfig{Log: 1, Index: 1000},
		},
	}

	entry0 := &EntryConfig{
		PublicKey: leafSPKI,
		CertConfigBase: CertConfigBase{
			NotBefore: nb,
			NotAfter:  na,
			DNSNames:  []string{"vector.example"},
		},
	}
	rawEntry0, err := MarshalTBSCertificateLogEntry(VersionPlants07, caID, entry0)
	if err != nil {
		t.Fatal(err)
	}
	rawNull := MarshalNullEntry(VersionPlants07)
	tree := NewStaticMerkleTree([][]byte{rawNull, rawEntry0})

	subtreeHash, err := SubtreeHash(tree, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	cosignedCA, err := cosignedMessage(VersionPlants07, caID, logID, 0, 0, 2, &subtreeHash)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := CreateCertificate(caCfg, tree, []*Cosigner{caCosigner, w1Cosigner}, entry0, &CertificateConfig{}, 1, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := CreateCACertificate(caCfg, caCosigner)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	pol := &Policy{Version: VersionPlants07}
	if err := pol.AddCA(caCert); err != nil {
		t.Fatal(err)
	}
	if err := pol.AddCosigner(w1ID, SignatureAlgorithmEd25519, w1SPKI); err != nil {
		t.Fatal(err)
	}
	if err := pol.RequireCosignersForAllCAs(w1ID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMTCProof(leafCert, pol); err != nil {
		t.Fatalf("VerifyMTCProof failed on E2E wire vector: %v", err)
	}

	leafHash := HashLeaf(rawEntry0)
	certHash := sha256.Sum256(certDER)
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"MTCLogEntry", fmt.Sprintf("%x", rawEntry0), "00000001a00302010230143112301006082b060105050719030d0481fd5901301e170d3236313230313030303030305a170d3236313230383030303030305a3000300506032b65700420c1740166d99db0a612e649c51509bf666c9e735dfb0c9b61f13db53e0d79823da320301e301c0603551d110101ff04123010820e766563746f722e6578616d706c65"},
		{"entry_hash", fmt.Sprintf("%x", leafHash[:]), "99d85f3a0c2b0462e6d869c6ceae7ddac527c1cc131f47af7ee1603905ab1499"},
		{"subtree_hash", fmt.Sprintf("%x", subtreeHash[:]), "0a46b9a7a4434b3fddb1c5740579fbd70e71c2d9e9ffd4871bc0c8bd34dfde4e"},
		{"CosignedSubtree", fmt.Sprintf("%x", cosignedCA), "737562747265652f76310a00176f69642f312e332e362e312e342e312e33323437332e3100000000000000001b6f69642f312e332e362e312e342e312e33323437332e312e302e31000000000000000000000000000000020a46b9a7a4434b3fddb1c5740579fbd70e71c2d9e9ffd4871bc0c8bd34dfde4e"},
		{"MTCProof", fmt.Sprintf("%x", leafCert.Signature), "000000000000000000000000000200208855508aade16ec573d21e6a485dfd0a7624085c1a14b5ecdd6485de0c6839a400008e0481fd5901004042edd6991162242b172fe3d8143b96c9cdf3126a6022491378efe0a50fd652e4d59bfc38ba8b9a81166126a9c5ad23ad0315de0b40fc82b7e3e2b4b743fd55090481fd590200401e85778ef2110b39f5ea55e5531d5f742935afe3784183634d95883eb6b792d5ee945846040fcb8c48782e6430500be3ada37582ec5bc33b3de5ab0311258209"},
		{"DER(Certificate) SHA-256", fmt.Sprintf("%x", certHash[:]), "1c55f5d02bd25a966b4ffd6d3732e139afe387c1d6fd6bb838a417a9dd60a5e0"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s mismatch:\n got  %s\n want %s", c.name, c.got, c.want)
		}
	}
}
