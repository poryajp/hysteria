package obfs

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testSIPClientHex = "4f5054494f4e53207369703a6578616d706c652e636f6d205349502f322e300d0a435365713a2031204f5054494f4e530d0a436f6e74656e742d4c656e6774683a20300d0a0d0a"
	testSIPServerHex = "5349502f322e3020323030204f4b0d0a435365713a2031204f5054494f4e530d0a416c6c6f773a20494e564954450d0a537570706f727465643a207265706c616365730d0a0d0a"
)

func TestParseHexHeader(t *testing.T) {
	b, err := ParseHexHeader(testSIPClientHex)
	require.NoError(t, err)
	assert.Equal(t, 71, len(b))
	assert.Equal(t, "OPTIONS sip:example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", string(b))

	b, err = ParseHexHeader("  0x" + testSIPServerHex + " \n")
	require.NoError(t, err)
	assert.Equal(t, 71, len(b))
	assert.Equal(t, "SIP/2.0 200 OK\r\nCSeq: 1 OPTIONS\r\nAllow: INVITE\r\nSupported: replaces\r\n\r\n", string(b))

	b, err = ParseHexHeader("   ")
	require.NoError(t, err)
	assert.Nil(t, b)

	_, err = ParseHexHeader("not-valid-hex")
	assert.Error(t, err)

	_, err = ParseHexHeader("abc") // odd length
	assert.Error(t, err)

	tooLong := bytes.Repeat([]byte("ab"), maxCustomHeaderLen+1)
	_, err = ParseHexHeader(string(tooLong))
	assert.ErrorIs(t, err, ErrCustomHeaderTooLong)
}

func TestHeaderCustomObfuscatorRoundTrip(t *testing.T) {
	clientHdr, err := ParseHexHeader(testSIPClientHex)
	require.NoError(t, err)
	serverHdr, err := ParseHexHeader(testSIPServerHex)
	require.NoError(t, err)

	clientObfs, err := newHeaderCustomObfuscator(clientHdr, serverHdr)
	require.NoError(t, err)
	serverObfs, err := newHeaderCustomObfuscator(serverHdr, clientHdr)
	require.NoError(t, err)

	payload := make([]byte, 1280)
	wire := make([]byte, udpBufferSize)
	decoded := make([]byte, udpBufferSize)

	for range 100 {
		_, err = rand.Read(payload)
		require.NoError(t, err)

		// Client -> Server
		n := clientObfs.Obfuscate(payload, wire)
		require.Equal(t, len(clientHdr)+len(payload), n)
		assert.True(t, bytes.HasPrefix(wire[:n], clientHdr))

		dn := serverObfs.Deobfuscate(wire[:n], decoded)
		require.Equal(t, len(payload), dn)
		assert.Equal(t, payload, decoded[:dn])

		// Server -> Client
		n = serverObfs.Obfuscate(payload, wire)
		require.Equal(t, len(serverHdr)+len(payload), n)
		assert.True(t, bytes.HasPrefix(wire[:n], serverHdr))

		dn = clientObfs.Deobfuscate(wire[:n], decoded)
		require.Equal(t, len(payload), dn)
		assert.Equal(t, payload, decoded[:dn])
	}
}

func TestHeaderCustomObfuscatorDropsInvalidPackets(t *testing.T) {
	clientHdr, err := ParseHexHeader(testSIPClientHex)
	require.NoError(t, err)
	serverHdr, err := ParseHexHeader(testSIPServerHex)
	require.NoError(t, err)

	serverObfs, err := newHeaderCustomObfuscator(serverHdr, clientHdr)
	require.NoError(t, err)

	out := make([]byte, udpBufferSize)

	// Too short / empty payload after header
	assert.Equal(t, 0, serverObfs.Deobfuscate(clientHdr[:10], out))
	assert.Equal(t, 0, serverObfs.Deobfuscate(clientHdr, out))

	// Wrong header (server header sent to server, or 1-bit flip)
	wrong := append(append([]byte(nil), serverHdr...), []byte("hello")...)
	assert.Equal(t, 0, serverObfs.Deobfuscate(wrong, out))

	corrupted := append(append([]byte(nil), clientHdr...), []byte("hello")...)
	corrupted[len(clientHdr)-1] ^= 0x01
	assert.Equal(t, 0, serverObfs.Deobfuscate(corrupted, out))

	// Output buffer too small
	valid := append(append([]byte(nil), clientHdr...), []byte("hello")...)
	assert.Equal(t, 0, serverObfs.Deobfuscate(valid, make([]byte, 3)))
	assert.Equal(t, 0, serverObfs.Obfuscate([]byte("hello"), make([]byte, 10)))
	assert.Equal(t, 0, serverObfs.Obfuscate(nil, out))
}

func TestWrapPacketConnHeaderCustomDropsNoiseWithoutError(t *testing.T) {
	cAddr, sAddr := makeAddrs()
	cRaw, sRaw := newMemPipe(cAddr, sAddr)
	defer cRaw.Close()
	defer sRaw.Close()

	cWrapped, err := WrapPacketConnHeaderCustomHex(cRaw, testSIPClientHex, testSIPServerHex)
	require.NoError(t, err)
	sWrapped, err := WrapPacketConnHeaderCustomHex(sRaw, testSIPServerHex, testSIPClientHex)
	require.NoError(t, err)

	// Inject random internet scanner noise directly onto server's raw pipe
	_, err = cRaw.WriteTo([]byte("GET / HTTP/1.1\r\n\r\n"), sAddr)
	require.NoError(t, err)
	_, err = cRaw.WriteTo([]byte("X"), sAddr)
	require.NoError(t, err)

	// Then send a valid obfuscated packet from the client
	want := []byte("quic-initial-payload-bytes")
	n, err := cWrapped.WriteTo(want, sAddr)
	require.NoError(t, err)
	assert.Equal(t, len(want), n)

	// Server must silently skip the two invalid packets and return the valid payload
	buf := make([]byte, 2048)
	rn, addr, err := sWrapped.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, cAddr, addr)
	assert.Equal(t, want, buf[:rn])

	// Server reply -> Client
	reply := []byte("quic-handshake-reply-bytes")
	n, err = sWrapped.WriteTo(reply, cAddr)
	require.NoError(t, err)
	assert.Equal(t, len(reply), n)

	rn, addr, err = cWrapped.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, sAddr, addr)
	assert.Equal(t, reply, buf[:rn])
}

func TestWrapPacketConnHeaderCustomValidation(t *testing.T) {
	_, err := WrapPacketConnHeaderCustom(fakePlainConn{}, nil, nil)
	assert.ErrorIs(t, err, ErrEmptyCustomHeader)

	_, err = WrapPacketConnHeaderCustomHex(fakePlainConn{}, "", "")
	assert.ErrorIs(t, err, ErrEmptyCustomHeader)

	_, err = WrapPacketConnHeaderCustomHex(fakePlainConn{}, "zz", "aa")
	assert.Error(t, err)

	_, err = WrapPacketConnHeaderCustomHex(fakePlainConn{}, "aa", "zz")
	assert.Error(t, err)

	// Preserves UDP-like optimizations when wrapping *net.UDPConn
	udp, err := net.ListenUDP("udp", &net.UDPAddr{})
	require.NoError(t, err)
	defer udp.Close()

	wrapped, err := WrapPacketConnHeaderCustomHex(udp, testSIPClientHex, testSIPServerHex)
	require.NoError(t, err)
	_, ok := wrapped.(*obfsPacketConnUDP)
	assert.True(t, ok)
}

func BenchmarkHeaderCustomObfuscator_Obfuscate(b *testing.B) {
	cHdr, _ := ParseHexHeader(testSIPClientHex)
	sHdr, _ := ParseHexHeader(testSIPServerHex)
	o, _ := newHeaderCustomObfuscator(cHdr, sHdr)
	in := make([]byte, 1280)
	_, _ = rand.Read(in)
	out := make([]byte, udpBufferSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o.Obfuscate(in, out)
	}
}

func BenchmarkHeaderCustomObfuscator_Deobfuscate(b *testing.B) {
	cHdr, _ := ParseHexHeader(testSIPClientHex)
	sHdr, _ := ParseHexHeader(testSIPServerHex)
	o, _ := newHeaderCustomObfuscator(cHdr, sHdr)
	in := make([]byte, len(sHdr)+1280)
	copy(in, sHdr)
	_, _ = rand.Read(in[len(sHdr):])
	out := make([]byte, udpBufferSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o.Deobfuscate(in, out)
	}
}
