//go:build tlsext

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package comm_test

import (
	"crypto"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext/pkixexttest"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/stretchr/testify/require"
)

// falconLeaf returns the PEM certificate and PKCS #8 key of a Falcon leaf of the set ps for host.
func (p extTLSPKI) falconLeaf(t *testing.T, host string, ps falcon.ParameterSet) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := falcon.GenerateKey(ps)
	require.NoError(t, err)
	cert, err := p.IssueLeafFor(host, key.Public())
	require.NoError(t, err)
	keyDER, err := falcon.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pkixexttest.PEM(cert), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// TestFalconTLSLeaf runs gRPC with mutual TLS over a Falcon chain with Falcon leaves of every
// parameter set, so that both CertificateVerify messages are Falcon. It needs the go-tlsext
// toolchain and the tlsext tag.
func TestFalconTLSLeaf(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			require.Contains(t, pkixext.TLSSchemesLog(), fmt.Sprintf("%s(0x%04x)", ps.Name, falcon.TLSCodepoint(ps)))
			newPKI := func(org string) extTLSPKI {
				p, err := pkixexttest.NewTLSPKIWith(org, func() (crypto.Signer, error) { return falcon.GenerateKey(ps) })
				require.NoError(t, err)
				return extTLSPKI{p}
			}
			org1 := newPKI("org1")
			serverCert, serverKey := org1.falconLeaf(t, "localhost", ps)
			clientCert, clientKey := org1.falconLeaf(t, "peer0.org1", ps)

			srv, address := startExtServer(t, comm.SecureOptions{
				UseTLS: true, RequireClientCert: true,
				Certificate: serverCert, Key: serverKey,
				ClientRootCAs: org1.anchors(),
			})
			require.True(t, srv.MutualTLSRequired())
			client := comm.SecureOptions{UseTLS: true, RequireClientCert: true, Certificate: clientCert, Key: clientKey, ServerRootCAs: org1.anchors()}
			require.NoError(t, dialExt(t, address, client))

			client.ServerRootCAs = newPKI("org2").anchors()
			require.ErrorContains(t, dialExt(t, address, client), "unknown authority")
		})
	}
}
