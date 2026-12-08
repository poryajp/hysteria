package cmd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

const (
	sipClientHex = "4f5054494f4e53207369703a6578616d706c652e636f6d205349502f322e300d0a435365713a2031204f5054494f4e530d0a436f6e74656e742d4c656e6774683a20300d0a0d0a"
	sipServerHex = "5349502f322e3020323030204f4b0d0a435365713a2031204f5054494f4e530d0a416c6c6f773a20494e564954450d0a537570706f727465643a207265706c616365730d0a0d0a"
)

type wireInspectPacketConn struct {
	net.PacketConn
	expectedSendPrefix []byte
	sentCount          atomic.Int64
	mismatchCount      atomic.Int64
}

func (c *wireInspectPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.sentCount.Add(1)
	if !bytes.HasPrefix(p, c.expectedSendPrefix) {
		c.mismatchCount.Add(1)
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestHeaderCustomWrapObfsValidation(t *testing.T) {
	rawConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer rawConn.Close()

	// Client validation errors
	cCfg := clientConfig{Obfs: clientConfigObfs{Type: "header-custom"}}
	_, err = cCfg.wrapObfs(rawConn)
	var cfgErr configError
	require.ErrorAs(t, err, &cfgErr)
	assert.Equal(t, "obfs.headerCustom", cfgErr.Field)

	cCfg.Obfs.HeaderCustom.Client = "zzzz"
	_, err = cCfg.wrapObfs(rawConn)
	require.ErrorAs(t, err, &cfgErr)
	assert.Equal(t, "obfs.headerCustom.client", cfgErr.Field)

	cCfg.Obfs.HeaderCustom.Client = sipClientHex
	cCfg.Obfs.HeaderCustom.Server = "123"
	_, err = cCfg.wrapObfs(rawConn)
	require.ErrorAs(t, err, &cfgErr)
	assert.Equal(t, "obfs.headerCustom.server", cfgErr.Field)

	// Server validation errors
	sCfg := serverConfig{Obfs: serverConfigObfs{Type: "header-custom"}}
	_, err = sCfg.wrapObfs(rawConn)
	require.ErrorAs(t, err, &cfgErr)
	assert.Equal(t, "obfs.headerCustom", cfgErr.Field)

	sCfg.Obfs.HeaderCustom.Client = "zzzz"
	_, err = sCfg.wrapObfs(rawConn)
	require.ErrorAs(t, err, &cfgErr)
	assert.Equal(t, "obfs.headerCustom.client", cfgErr.Field)

	sCfg.Obfs.HeaderCustom.Client = sipClientHex
	sCfg.Obfs.HeaderCustom.Server = "123"
	_, err = sCfg.wrapObfs(rawConn)
	require.ErrorAs(t, err, &cfgErr)
	assert.Equal(t, "obfs.headerCustom.server", cfgErr.Field)
}

func TestHeaderCustomHysteriaIntegration(t *testing.T) {
	previousLogger := logger
	logger = zap.NewNop()
	t.Cleanup(func() { logger = previousLogger })

	clientPrefix, err := hex.DecodeString(sipClientHex)
	require.NoError(t, err)
	serverPrefix, err := hex.DecodeString(sipServerHex)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	_, err = runCert(certOptions{
		Hosts: "sip.example.com", CertFile: certFile, KeyFile: keyFile, ValidFor: time.Hour,
	})
	require.NoError(t, err)

	// Start server with header-custom SIP hex obfuscation
	rawServerConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawServerConn.Close() })

	serverInspector := &wireInspectPacketConn{
		PacketConn:         rawServerConn,
		expectedSendPrefix: serverPrefix,
	}

	sCfg := serverConfig{
		Obfs: serverConfigObfs{
			Type: "header-custom",
			HeaderCustom: serverConfigObfsHeaderCustom{
				Client: sipClientHex,
				Server: sipServerHex,
			},
		},
		TLS:  &serverConfigTLS{Cert: certFile, Key: keyFile},
		Auth: serverConfigAuth{Type: "password", Password: "secret-password"},
	}
	wrappedServerConn, err := sCfg.wrapObfs(serverInspector)
	require.NoError(t, err)

	sc := &server.Config{Conn: wrappedServerConn}
	require.NoError(t, sCfg.fillTLSConfig(sc))
	require.NoError(t, sCfg.fillAuthenticator(sc))

	srv, err := server.NewServer(sc)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	go srv.Serve()

	// Send stray garbage UDP packets to the server port before connecting
	// to verify the server silently drops them without closing the listener.
	noiseConn, err := net.DialUDP("udp", nil, rawServerConn.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	_, err = noiseConn.Write([]byte("X"))
	require.NoError(t, err)
	_, err = noiseConn.Write([]byte("random-scanner-packet-without-sip-header"))
	require.NoError(t, err)
	_ = noiseConn.Close()

	// Start a local TCP echo target to test real proxied traffic
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// Connect client using matching header-custom config
	cCfg := clientConfig{
		Obfs: clientConfigObfs{
			Type: "header-custom",
			HeaderCustom: clientConfigObfsHeaderCustom{
				Client: sipClientHex,
				Server: sipServerHex,
			},
		},
		TLS: clientConfigTLS{
			SNI: "sip.example.com",
			CA:  certFile,
		},
	}

	var clientInspector *wireInspectPacketConn
	cc := &client.Config{
		ServerAddr: rawServerConn.LocalAddr(),
		Auth:       "secret-password",
		ConnFactory: &singleUseConnFactory{
			Open: func() (net.PacketConn, error) {
				rawClientConn, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					return nil, err
				}
				clientInspector = &wireInspectPacketConn{
					PacketConn:         rawClientConn,
					expectedSendPrefix: clientPrefix,
				}
				return cCfg.wrapObfs(clientInspector)
			},
		},
	}
	require.NoError(t, cCfg.fillTLSConfig(cc))

	cli, _, err := client.NewClient(cc)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })

	// Proxy 64 KB over TCP through the header-custom QUIC tunnel
	proxyConn, err := cli.TCP(echoLn.Addr().String())
	require.NoError(t, err)
	defer proxyConn.Close()

	payload := bytes.Repeat([]byte("Hysteria2-SIP-HeaderCustom-OK!"), 2048)
	errCh := make(chan error, 1)
	go func() {
		_, wErr := proxyConn.Write(payload)
		errCh <- wErr
	}()
	echoed := make([]byte, len(payload))
	_, err = io.ReadFull(proxyConn, echoed)
	require.NoError(t, err)
	require.NoError(t, <-errCh)
	assert.Equal(t, payload, echoed)

	// Verify every raw packet on the wire had the exact expected hex header
	require.NotNil(t, clientInspector)
	assert.Greater(t, clientInspector.sentCount.Load(), int64(0))
	assert.Equal(t, int64(0), clientInspector.mismatchCount.Load(), "every client UDP packet must start with client hex header")
	assert.Greater(t, serverInspector.sentCount.Load(), int64(0))
	assert.Equal(t, int64(0), serverInspector.mismatchCount.Load(), "every server UDP packet must start with server hex header")

	// Also confirm a plain (un-obfuscated) client cannot connect
	plainCC := &client.Config{
		ServerAddr: rawServerConn.LocalAddr(),
		Auth:       "secret-password",
		QUICConfig: client.QUICConfig{
			MaxIdleTimeout: 4 * time.Second,
		},
	}
	require.NoError(t, cCfg.fillTLSConfig(plainCC))
	// Use a short deadline on plain socket so handshake fails quickly
	plainCC.ConnFactory = &singleUseConnFactory{
		Open: func() (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			_ = pc.SetDeadline(time.Now().Add(400 * time.Millisecond))
			return pc, nil
		},
	}
	plainCli, _, err := client.NewClient(plainCC)
	if plainCli != nil {
		_ = plainCli.Close()
	}
	require.Error(t, err)
	assert.False(t, errors.Is(err, io.EOF))
}
