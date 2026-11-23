/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package msp

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/slhdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The chain and CRL made by OpenSSL with oqs-provider; the origin is in testdata/falcon-oqs-provider/SOURCE.
const falconOQSProviderChain = "testdata/falcon-oqs-provider"

func newFalconKey(t *testing.T, ps falcon.ParameterSet) *falcon.PrivateKey {
	t.Helper()
	key, err := falcon.GenerateKey(ps)
	require.NoError(t, err)
	return key
}

// writeFalconMSPDir writes a local MSP whose identity key is Falcon.
func writeFalconMSPDir(t *testing.T, root *x509.Certificate, intermediates []*x509.Certificate, leaf *x509.Certificate, leafKey *falcon.PrivateKey, crls ...[]byte) string {
	t.Helper()
	dir := writeCompositeMSPDir(t, root, intermediates, leaf, newECDSAKey(t), crls...)
	keyDER, err := falcon.MarshalPKCS8PrivateKey(leafKey)
	require.NoError(t, err)
	writePEM(t, filepath.Join(dir, "keystore", "key.pem"), "PRIVATE KEY", keyDER)
	return dir
}

// TestFalconIdentity covers an MSP with Falcon material in the four parameter sets: the CA and the
// identity use the same set, and the identity must sign the full message.
func TestFalconIdentity(t *testing.T) {
	msg := []byte("a message signed by a Falcon identity")
	digest := sha256.Sum256(msg)

	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			caKey := newFalconKey(t, ps)
			ca := issueExtTestCert(t, compositeCATemplate("falcon-ca"), nil, caKey.PublicKey(), caKey)
			signerKey := newFalconKey(t, ps)
			leaf := issueExtTestCert(t, compositeLeafTemplate("falcon-identity"), ca, signerKey.PublicKey(), caKey)

			thisMSP := getLocalMSPWithVersion(t, writeFalconMSPDir(t, ca, nil, leaf, signerKey), MSPv3_0)
			id, err := thisMSP.GetDefaultSigningIdentity()
			require.NoError(t, err, "a Falcon identity must be usable")
			require.NoError(t, thisMSP.Validate(id.GetPublicVersion()), "the algorithm gate must admit Falcon")
			require.True(t, signsFullMessage(leaf.PublicKeyAlgorithm, leaf))

			sig, err := id.Sign(msg)
			require.NoError(t, err)
			assert.NoError(t, id.Verify(msg, sig))
			assert.Error(t, id.Verify([]byte("another message"), sig))
			tampered := append([]byte{}, sig...)
			tampered[len(tampered)/2] ^= 0x01
			assert.Error(t, id.Verify(msg, tampered))

			assert.NoError(t, falcon.Verify(signerKey.PublicKey(), msg, sig), "Falcon must sign the full message")
			assert.Error(t, falcon.Verify(signerKey.PublicKey(), digest[:], sig))

			deserialized := deserializeTestIdentity(t, thisMSP, leaf)
			require.NoError(t, thisMSP.Validate(deserialized))
			assert.NoError(t, deserialized.Verify(msg, sig))
		})
	}
}

func TestFalconIdentityRejectedBeforeV3(t *testing.T) {
	caKey := newFalconKey(t, falcon.Falcon512)
	ca := issueExtTestCert(t, compositeCATemplate("falcon-ca"), nil, caKey.PublicKey(), caKey)
	signerKey := newFalconKey(t, falcon.Falcon512)
	leaf := issueExtTestCert(t, compositeLeafTemplate("falcon-identity"), ca, signerKey.PublicKey(), caKey)

	_, err := getLocalMSPWithVersionAndError(t, writeFalconMSPDir(t, ca, nil, leaf, signerKey), MSPv1_4_3)
	require.ErrorContains(t, err, "is not supported", "MSPv1_4_3 must not admit Falcon")
}

// TestFalconIntermediateCA covers a Falcon root and intermediate, with the identity issued by the
// intermediate. An identity issued directly by the root is refused.
func TestFalconIntermediateCA(t *testing.T) {
	rootKey := newFalconKey(t, falcon.Falcon1024)
	root := issueExtTestCert(t, compositeCATemplate("falcon-root"), nil, rootKey.PublicKey(), rootKey)
	interKey := newFalconKey(t, falcon.FalconPadded1024)
	inter := issueExtTestCert(t, compositeCATemplate("falcon-intermediate"), root, interKey.PublicKey(), rootKey)
	signerKey := newFalconKey(t, falcon.Falcon512)
	leaf := issueExtTestCert(t, compositeLeafTemplate("falcon-identity"), inter, signerKey.PublicKey(), interKey)

	thisMSP := getLocalMSPWithVersion(t, writeFalconMSPDir(t, root, []*x509.Certificate{inter}, leaf, signerKey), MSPv3_0)
	id, err := thisMSP.GetDefaultSigningIdentity()
	require.NoError(t, err)
	require.NoError(t, thisMSP.Validate(id.GetPublicVersion()))
	chain, err := thisMSP.(*bccspmsp).getCertificationChain(id.GetPublicVersion())
	require.NoError(t, err)
	require.Len(t, chain, 3)
	assert.True(t, chain[1].Equal(inter))
	assert.True(t, chain[2].Equal(root))

	fromRoot := issueExtTestCert(t, compositeLeafTemplate("issued-by-root"), root, newFalconKey(t, falcon.Falcon512).PublicKey(), rootKey)
	require.ErrorContains(t, thisMSP.Validate(deserializeTestIdentity(t, thisMSP, fromRoot)), "should be a leaf of the certification tree")
}

// TestFalconMixedSchemes covers chains where each link is verified by the scheme of its own
// signature, with Falcon next to ECDSA, SLH-DSA and Composite ML-DSA.
func TestFalconMixedSchemes(t *testing.T) {
	msg := []byte("a message signed under a mixed chain")
	cases := map[string]struct {
		root, inter crypto.Signer
		signer      crypto.Signer
	}{
		"ECDSA root, Falcon intermediate, Falcon identity":     {newECDSAKey(t), newFalconKey(t, falcon.FalconPadded512), newFalconKey(t, falcon.Falcon512)},
		"SLH-DSA root, Falcon intermediate, ECDSA identity":    {newSLHDSAKey(t, slhdsa.SHA2_128f), newFalconKey(t, falcon.Falcon1024), newECDSAKey(t)},
		"Falcon root, Composite intermediate, Falcon identity": {newFalconKey(t, falcon.Falcon1024), newCompositeKey(t, 65), newFalconKey(t, falcon.FalconPadded512)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root := issueExtTestCert(t, compositeCATemplate("root"), nil, c.root.Public(), c.root)
			inter := issueExtTestCert(t, compositeCATemplate("intermediate"), root, c.inter.Public(), c.root)
			leaf := issueExtTestCert(t, compositeLeafTemplate("identity"), inter, c.signer.Public(), c.inter)

			var dir string
			if key, ok := c.signer.(*falcon.PrivateKey); ok {
				dir = writeFalconMSPDir(t, root, []*x509.Certificate{inter}, leaf, key)
			} else {
				dir = writeExtMSPDir(t, root, []*x509.Certificate{inter}, leaf, c.signer)
			}
			thisMSP := getLocalMSPWithVersion(t, dir, MSPv3_0)
			id, err := thisMSP.GetDefaultSigningIdentity()
			require.NoError(t, err)
			require.NoError(t, thisMSP.Validate(id.GetPublicVersion()))
			sig, err := id.Sign(msg)
			require.NoError(t, err)
			assert.NoError(t, id.Verify(msg, sig))
		})
	}
}

func TestFalconIdentityFromOtherCA(t *testing.T) {
	caKey := newFalconKey(t, falcon.Falcon512)
	ca := issueExtTestCert(t, compositeCATemplate("falcon-ca"), nil, caKey.PublicKey(), caKey)
	signerKey := newFalconKey(t, falcon.Falcon512)
	leaf := issueExtTestCert(t, compositeLeafTemplate("falcon-identity"), ca, signerKey.PublicKey(), caKey)
	thisMSP := getLocalMSPWithVersion(t, writeFalconMSPDir(t, ca, nil, leaf, signerKey), MSPv3_0)

	otherKey := newFalconKey(t, falcon.Falcon512)
	other := issueExtTestCert(t, compositeCATemplate("falcon-ca"), nil, otherKey.PublicKey(), otherKey)
	outsider := issueExtTestCert(t, compositeLeafTemplate("outsider"), other, newFalconKey(t, falcon.Falcon512).PublicKey(), otherKey)
	require.ErrorContains(t, thisMSP.Validate(deserializeTestIdentity(t, thisMSP, outsider)), "unknown authority")
}

// TestFalconRevocation covers the Falcon CRL: the one of the CA revokes the identity, and one
// signed by another key is ignored.
func TestFalconRevocation(t *testing.T) {
	caKey := newFalconKey(t, falcon.FalconPadded1024)
	ca := issueExtTestCert(t, compositeCATemplate("falcon-ca"), nil, caKey.PublicKey(), caKey)
	signerKey := newFalconKey(t, falcon.Falcon512)
	leaf := issueExtTestCert(t, compositeLeafTemplate("falcon-identity"), ca, signerKey.PublicKey(), caKey)
	other := issueExtTestCert(t, compositeLeafTemplate("other-identity"), ca, newFalconKey(t, falcon.Falcon512).PublicKey(), caKey)

	crl := extTestCRL(t, ca, caKey, other.SerialNumber)
	thisMSP := getLocalMSPWithVersion(t, writeFalconMSPDir(t, ca, nil, leaf, signerKey, crl), MSPv3_0)
	require.NoError(t, thisMSP.Validate(deserializeTestIdentity(t, thisMSP, leaf)))
	require.ErrorContains(t, thisMSP.Validate(deserializeTestIdentity(t, thisMSP, other)), "revoked")

	forged := extTestCRL(t, ca, newFalconKey(t, falcon.FalconPadded1024), other.SerialNumber)
	forgedMSP := getLocalMSPWithVersion(t, writeFalconMSPDir(t, ca, nil, leaf, signerKey, forged), MSPv3_0)
	require.NoError(t, forgedMSP.Validate(deserializeTestIdentity(t, forgedMSP, other)))
}

// TestFalconTLSCAs covers an MSP whose TLS root and intermediate are Falcon, next to an ECDSA
// identity chain. MSP v3 validates the TLS intermediate through pkixext; earlier versions verify it
// with crypto/x509 and refuse it.
func TestFalconTLSCAs(t *testing.T) {
	caKey := newECDSAKey(t)
	ca := issueExtTestCert(t, compositeCATemplate("ecdsa-ca"), nil, caKey.Public(), caKey)
	signerKey := newECDSAKey(t)
	leaf := issueExtTestCert(t, compositeLeafTemplate("ecdsa-identity"), ca, signerKey.Public(), caKey)

	tlsRootKey := newFalconKey(t, falcon.Falcon1024)
	tlsRoot := issueExtTestCert(t, compositeCATemplate("falcon-tlsroot"), nil, tlsRootKey.PublicKey(), tlsRootKey)
	tlsInterKey := newFalconKey(t, falcon.Falcon512)
	tlsInter := issueExtTestCert(t, compositeCATemplate("falcon-tlsinter"), tlsRoot, tlsInterKey.PublicKey(), tlsRootKey)
	strayInter := issueExtTestCert(t, compositeCATemplate("falcon-stray"), tlsRoot, tlsInterKey.PublicKey(), newFalconKey(t, falcon.Falcon1024))

	writeDir := func(t *testing.T, inter *x509.Certificate) string {
		dir := writeExtMSPDir(t, ca, nil, leaf, signerKey)
		writePEM(t, filepath.Join(dir, "tlscacerts", "tlsroot.pem"), "CERTIFICATE", tlsRoot.Raw)
		writePEM(t, filepath.Join(dir, "tlsintermediatecerts", "tlsinter.pem"), "CERTIFICATE", inter.Raw)
		return dir
	}

	t.Run("accepted with V3_0", func(t *testing.T) {
		thisMSP := getLocalMSPWithVersion(t, writeDir(t, tlsInter), MSPv3_0)
		require.Len(t, thisMSP.GetTLSIntermediateCerts(), 1)
	})
	t.Run("intermediate not signed by the root", func(t *testing.T) {
		_, err := getLocalMSPWithVersionAndError(t, writeDir(t, strayInter), MSPv3_0)
		require.ErrorContains(t, err, "CA Certificate is not valid")
	})
	t.Run("refused before V3_0", func(t *testing.T) {
		_, err := getLocalMSPWithVersionAndError(t, writeDir(t, tlsInter), MSPv1_4_3)
		require.ErrorContains(t, err, "CA Certificate is not valid")
	})
}

// TestFalconOQSProviderChain builds MSPs from the chain and CRLs made by OpenSSL with
// oqs-provider: the Falcon-512 identity is valid and signs, and the CRL revokes the
// Falcon-padded-512 identity. The MSP requires the authorityKeyIdentifier extension in a CRL, so
// it refuses crl.pem and accepts crl-aki.pem.
func TestFalconOQSProviderChain(t *testing.T) {
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(falconOQSProviderChain, name))
		require.NoError(t, err)
		return raw
	}
	cert := func(name string) *x509.Certificate {
		block, _ := pem.Decode(read(name))
		require.NotNil(t, block)
		c, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return c
	}
	root, inter := cert("root.pem"), cert("inter.pem")
	crl := func(name string) []byte {
		block, _ := pem.Decode(read(name))
		require.NotNil(t, block)
		return block.Bytes
	}

	writeDir := func(t *testing.T, leafName string, crls ...[]byte) string {
		dir := writeCompositeMSPDir(t, root, []*x509.Certificate{inter}, cert(leafName+".pem"), newECDSAKey(t), crls...)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "keystore", "key.pem"), read(leafName+".key"), 0o600))
		return dir
	}

	_, err := getLocalMSPWithVersionAndError(t, writeDir(t, "leaf-falcon512", crl("crl.pem")), MSPv3_0)
	require.ErrorContains(t, err, "authorityKeyIdentifier not found")

	thisMSP := getLocalMSPWithVersion(t, writeDir(t, "leaf-falcon512", crl("crl-aki.pem")), MSPv3_0)
	id, err := thisMSP.GetDefaultSigningIdentity()
	require.NoError(t, err)
	require.NoError(t, thisMSP.Validate(id.GetPublicVersion()))
	msg := []byte("a message signed by an identity issued by OpenSSL")
	sig, err := id.Sign(msg)
	require.NoError(t, err)
	assert.NoError(t, id.Verify(msg, sig))

	revoked := cert("leaf-falconpadded512.pem")
	require.ErrorContains(t, thisMSP.Validate(deserializeTestIdentity(t, thisMSP, revoked)), "revoked")

	withoutCRL := getLocalMSPWithVersion(t, writeDir(t, "leaf-falconpadded512"), MSPv3_0)
	require.NoError(t, withoutCRL.Validate(deserializeTestIdentity(t, withoutCRL, revoked)))
}
