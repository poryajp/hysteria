package cmd

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/stretchr/testify/assert"

	"github.com/spf13/viper"
)

// TestClientConfig tests the parsing of the client config
func TestClientConfig(t *testing.T) {
	viper.SetConfigFile("client_test.yaml")
	err := viper.ReadInConfig()
	assert.NoError(t, err)
	var config clientConfig
	err = viper.Unmarshal(&config)
	assert.NoError(t, err)
	assertAllFieldsSet(t, config, "client")
	assert.Equal(t, config, clientConfig{
		Server:      "example.com",
		Auth:        "weak_ahh_password",
		Connections: intRef(4),
		LoadBalance: "round-robin",
		Realm: clientConfigRealm{
			STUNServers:  []string{"stun1.example.com:3478", "stun2.example.com:3478"},
			STUNTimeout:  6 * time.Second,
			PunchTimeout: 12 * time.Second,
			Insecure:     true,
			IPMode:       "v4",
			PortMapping: realmPortMappingConfig{
				Enabled:  true,
				Timeout:  3 * time.Second,
				Lifetime: 2 * time.Hour,
			},
		},
		Transport: clientConfigTransport{
			Type: "udp",
			UDP: clientConfigTransportUDP{
				HopInterval:    30 * time.Second,
				MinHopInterval: 10 * time.Second,
				MaxHopInterval: 50 * time.Second,
			},
		},
		Obfs: clientConfigObfs{
			Type: "salamander",
			Salamander: clientConfigObfsSalamander{
				Password: "cry_me_a_r1ver",
			},
			Gecko: clientConfigObfsGecko{
				Password:      "g3ck0_in_the_wall",
				MinPacketSize: 100,
				MaxPacketSize: 1200,
			},
			HeaderCustom: clientConfigObfsHeaderCustom{
				Client: "4f5054494f4e53207369703a6578616d706c652e636f6d205349502f322e300d0a435365713a2031204f5054494f4e530d0a436f6e74656e742d4c656e6774683a20300d0a0d0a",
				Server: "5349502f322e3020323030204f4b0d0a435365713a2031204f5054494f4e530d0a416c6c6f773a20494e564954450d0a537570706f727465643a207265706c616365730d0a0d0a",
			},
		},
		TLS: clientConfigTLS{
			SNI:               "another.example.com",
			Insecure:          true,
			PinSHA256:         "114515DEADBEEF",
			CA:                "custom_ca.crt",
			ClientCertificate: "client.crt",
			ClientKey:         "client.key",
			ECH:               "AEv+DQBHAAAgACB3rc0Q",
		},
		QUIC: clientConfigQUIC{
			InitStreamReceiveWindow:     1145141,
			MaxStreamReceiveWindow:      1145142,
			InitConnectionReceiveWindow: 1145143,
			MaxConnectionReceiveWindow:  1145144,
			MaxIdleTimeout:              10 * time.Second,
			KeepAlivePeriod:             4 * time.Second,
			DisablePathMTUDiscovery:     true,
			DisableChromeParrot:         true,
			Sockopts: clientConfigQUICSockopts{
				BindInterface:       stringRef("eth0"),
				FirewallMark:        uint32Ref(1234),
				FdControlUnixSocket: stringRef("test.sock"),
			},
		},
		Mimic: mimicConfig{
			Enabled:   true,
			Interface: "eth0",
			XDPMode:   "skb",
			Path:      "/usr/bin/mimic",
			ExtraArgs: []string{"--padding", "random"},
		},
		Congestion: clientConfigCongestion{
			Type:       "bbr",
			BBRProfile: "aggressive",
		},
		Bandwidth: clientConfigBandwidth{
			Up:                      "200 mbps",
			Down:                    "1 gbps",
			DisableLossCompensation: true,
			Mode:                    "per-connection",
		},
		FastOpen: true,
		Lazy:     true,
		SOCKS5: &socks5Config{
			Listen:     "127.0.0.1:1080",
			Username:   "anon",
			Password:   "bro",
			DisableUDP: true,
		},
		HTTP: &httpConfig{
			Listen:   "127.0.0.1:8080",
			Username: "qqq",
			Password: "bruh",
			Realm:    "martian",
		},
		TCPForwarding: []tcpForwardingEntry{
			{
				Listen: "127.0.0.1:8088",
				Remote: "internal.example.com:80",
			},
		},
		UDPForwarding: []udpForwardingEntry{
			{
				Listen:  "127.0.0.1:5353",
				Remote:  "internal.example.com:53",
				Timeout: 50 * time.Second,
			},
		},
		TCPTProxy: &tcpTProxyConfig{
			Listen: "127.0.0.1:2500",
		},
		UDPTProxy: &udpTProxyConfig{
			Listen:  "127.0.0.1:2501",
			Timeout: 20 * time.Second,
		},
		TCPRedirect: &tcpRedirectConfig{
			Listen: "127.0.0.1:3500",
		},
		TUN: &tunConfig{
			Name:    "hytun",
			MTU:     1500,
			Timeout: 60 * time.Second,
			Address: struct {
				IPv4 string `mapstructure:"ipv4"`
				IPv6 string `mapstructure:"ipv6"`
			}{IPv4: "100.100.100.101/30", IPv6: "2001::ffff:ffff:ffff:fff1/126"},
			Route: &struct {
				IPv4        []string `mapstructure:"ipv4"`
				IPv6        []string `mapstructure:"ipv6"`
				IPv4Exclude []string `mapstructure:"ipv4Exclude"`
				IPv6Exclude []string `mapstructure:"ipv6Exclude"`
			}{
				IPv4:        []string{"0.0.0.0/0"},
				IPv6:        []string{"2000::/3"},
				IPv4Exclude: []string{"192.0.2.1/32"},
				IPv6Exclude: []string{"2001:db8::1/128"},
			},
		},
	})
}

// TestClientConfigURI tests URI-related functions of clientConfig
func TestClientConfigURI(t *testing.T) {
	tests := []struct {
		uri    string
		uriOK  bool
		config *clientConfig
	}{
		{
			uri:   "hysteria2://god@zilla.jp/",
			uriOK: true,
			config: &clientConfig{
				Server: "zilla.jp",
				Auth:   "god",
			},
		},
		{
			uri:   "hysteria2://john:wick@continental.org:4443/",
			uriOK: true,
			config: &clientConfig{
				Server: "continental.org:4443",
				Auth:   "john:wick",
			},
		},
		{
			uri:   "hysteria2://saul@better.call:7000-10000,20000/",
			uriOK: true,
			config: &clientConfig{
				Server: "better.call:7000-10000,20000",
				Auth:   "saul",
			},
		},
		{
			uri:   "hysteria2://noauth.com/?ech=AAj%2BDQAEAAAAAA%3D%3D&insecure=1&obfs=salamander&obfs-password=66ccff&pinSHA256=deadbeef&sni=crap.cc",
			uriOK: true,
			config: &clientConfig{
				Server: "noauth.com",
				Auth:   "",
				Obfs: clientConfigObfs{
					Type: "salamander",
					Salamander: clientConfigObfsSalamander{
						Password: "66ccff",
					},
				},
				TLS: clientConfigTLS{
					SNI:       "crap.cc",
					Insecure:  true,
					PinSHA256: "deadbeef",
					ECH:       "AAj+DQAEAAAAAA==",
				},
			},
		},
		{
			uri:   "hysteria2://pw@geckotown.com:8443/?obfs=gecko&obfs-password=hidden",
			uriOK: true,
			config: &clientConfig{
				Server: "geckotown.com:8443",
				Auth:   "pw",
				Obfs: clientConfigObfs{
					Type: "gecko",
					Gecko: clientConfigObfsGecko{
						Password: "hidden",
					},
				},
			},
		},
		{
			uri:   "hysteria2://pw@sip.example.com:443/?obfs=header-custom&obfs-client=4f5054494f4e53&obfs-server=5349502f322e30",
			uriOK: true,
			config: &clientConfig{
				Server: "sip.example.com:443",
				Auth:   "pw",
				Obfs: clientConfigObfs{
					Type: "header-custom",
					HeaderCustom: clientConfigObfsHeaderCustom{
						Client: "4f5054494f4e53",
						Server: "5349502f322e30",
					},
				},
			},
		},
		{
			uri:    "invalid.bs",
			uriOK:  false,
			config: nil,
		},
		{
			uri:    "https://www.google.com/search?q=test",
			uriOK:  false,
			config: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.uri, func(t *testing.T) {
			// Test parseURI
			nc := &clientConfig{Server: test.uri}
			assert.Equal(t, nc.parseURI(), test.uriOK)
			if test.uriOK {
				assert.Equal(t, nc, test.config)
			}
			// Test URI generation
			if test.config != nil {
				assert.Equal(t, test.config.URI(), test.uri)
			}
		})
	}
}

func TestClientConfigParseRealmAddr(t *testing.T) {
	c := &clientConfig{Server: "realm+http://token@example.com/realm?stun=stun1.example.com:3478&stun=stun2.example.com:3478"}
	addr, ok, err := c.parseRealmAddr()
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "http", addr.RendezvousScheme)
	assert.Equal(t, "token", addr.Token)
	assert.Equal(t, "realm", addr.RealmID)
	assert.Equal(t, []string{"stun1.example.com:3478", "stun2.example.com:3478"}, c.realmSTUNServers(addr))
}

func TestClientConfigRealmSTUNServers(t *testing.T) {
	addr, ok, err := (&clientConfig{Server: "realm://token@example.com/realm"}).parseRealmAddr()
	assert.NoError(t, err)
	assert.True(t, ok)

	c := &clientConfig{}
	assert.Equal(t, defaultRealmSTUNServers, c.realmSTUNServers(addr))

	c.Realm.STUNServers = []string{"custom.example.com:3478"}
	assert.Equal(t, []string{"custom.example.com:3478"}, c.realmSTUNServers(addr))
}

func TestClientConfigParseInvalidRealmAddr(t *testing.T) {
	_, ok, err := (&clientConfig{Server: "realm://example.com/realm"}).parseRealmAddr()
	assert.True(t, ok)
	assert.Error(t, err)
}

func TestSingleUseConnFactory(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	assert.NoError(t, err)
	defer conn.Close()

	f := &singleUseConnFactory{Open: func() (net.PacketConn, error) { return conn, nil }}
	got, err := f.New(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.NoError(t, err)
	assert.Equal(t, conn, got)

	_, err = f.New(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.Error(t, err)
}

func TestParseAddrPorts(t *testing.T) {
	addrs, err := parseAddrPorts([]string{"198.51.100.20:4433", "[2001:db8::1]:4433"})
	assert.NoError(t, err)
	assert.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.20:4433"),
		netip.MustParseAddrPort("[2001:db8::1]:4433"),
	}, addrs)

	_, err = parseAddrPorts([]string{"not-an-address"})
	assert.Error(t, err)
}

func TestClientFillCongestionConfig(t *testing.T) {
	t.Run("defaults to bbr standard", func(t *testing.T) {
		hyConfig := &client.Config{}
		err := (&clientConfig{}).fillCongestionConfig(hyConfig)
		assert.NoError(t, err)
		assert.Equal(t, "bbr", hyConfig.CongestionConfig.Type)
		assert.Equal(t, "standard", hyConfig.CongestionConfig.BBRProfile)
	})

	t.Run("reno ignores bbr profile", func(t *testing.T) {
		hyConfig := &client.Config{}
		err := (&clientConfig{
			Congestion: clientConfigCongestion{
				Type:       "reno",
				BBRProfile: "definitely-invalid",
			},
		}).fillCongestionConfig(hyConfig)
		assert.NoError(t, err)
		assert.Equal(t, "reno", hyConfig.CongestionConfig.Type)
		assert.Empty(t, hyConfig.CongestionConfig.BBRProfile)
	})

	t.Run("rejects invalid type", func(t *testing.T) {
		err := (&clientConfig{
			Congestion: clientConfigCongestion{Type: "cubic"},
		}).fillCongestionConfig(&client.Config{})
		assert.EqualError(t, err, `invalid config: congestion.type: unsupported congestion type "cubic"`)
	})

	t.Run("rejects invalid bbr profile", func(t *testing.T) {
		err := (&clientConfig{
			Congestion: clientConfigCongestion{
				Type:       "bbr",
				BBRProfile: "turbo",
			},
		}).fillCongestionConfig(&client.Config{})
		assert.EqualError(t, err, `invalid config: congestion.bbrProfile: unsupported BBR profile "turbo"`)
	})
}

func TestClientTransportUDPHopIntervalConfig(t *testing.T) {
	t.Run("fixed interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{HopInterval: 30 * time.Second}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Equal(t, 30*time.Second, cfg.Min)
		assert.Equal(t, 30*time.Second, cfg.Max)
	})

	t.Run("range interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{
			MinHopInterval: 10 * time.Second,
			MaxHopInterval: 30 * time.Second,
		}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Equal(t, 10*time.Second, cfg.Min)
		assert.Equal(t, 30*time.Second, cfg.Max)
	})

	t.Run("default interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Zero(t, cfg.Min)
		assert.Zero(t, cfg.Max)
	})

	t.Run("rejects mixed fields", func(t *testing.T) {
		_, err := (clientConfigTransportUDP{
			HopInterval:    30 * time.Second,
			MinHopInterval: 10 * time.Second,
			MaxHopInterval: 30 * time.Second,
		}).hopIntervalConfig()
		assert.EqualError(t, err, "hopInterval cannot be used together with minHopInterval or maxHopInterval")
	})

	t.Run("rejects partial range", func(t *testing.T) {
		_, err := (clientConfigTransportUDP{
			MinHopInterval: 10 * time.Second,
		}).hopIntervalConfig()
		assert.EqualError(t, err, "minHopInterval and maxHopInterval must both be set")
	})
}

func stringRef(s string) *string {
	return &s
}

func uint32Ref(i uint32) *uint32 {
	return &i
}

func intRef(i int) *int {
	return &i
}

func TestClientPoolConfigValidation(t *testing.T) {
	n, err := (&clientConfig{}).connectionCount()
	assert.NoError(t, err)
	assert.Equal(t, 1, n)

	for _, valid := range []int{1, 16, 32} {
		n, err := (&clientConfig{Connections: intRef(valid)}).connectionCount()
		assert.NoError(t, err)
		assert.Equal(t, valid, n)
	}

	for _, invalid := range []int{0, -1, 33, 100} {
		_, err := (&clientConfig{Connections: intRef(invalid)}).connectionCount()
		assert.Error(t, err)
	}

	lb, err := (&clientConfig{}).loadBalanceStrategy()
	assert.NoError(t, err)
	assert.Equal(t, client.LoadBalanceLeastActive, lb)

	lb, err = (&clientConfig{LoadBalance: "ROUND-ROBIN"}).loadBalanceStrategy()
	assert.NoError(t, err)
	assert.Equal(t, client.LoadBalanceRoundRobin, lb)

	_, err = (&clientConfig{LoadBalance: "random"}).loadBalanceStrategy()
	assert.Error(t, err)

	mode, err := (&clientConfig{}).bandwidthMode()
	assert.NoError(t, err)
	assert.Equal(t, bandwidthModeShared, mode)

	mode, err = (&clientConfig{Bandwidth: clientConfigBandwidth{Mode: "per-connection"}}).bandwidthMode()
	assert.NoError(t, err)
	assert.Equal(t, bandwidthModePerConnection, mode)

	_, err = (&clientConfig{Bandwidth: clientConfigBandwidth{Mode: "split"}}).bandwidthMode()
	assert.Error(t, err)

	// Realm with fixed lport must reject connections > 1
	err = (&clientConfig{
		Server:      "realm://token@example.com/myrealm?lport=4433",
		Connections: intRef(2),
	}).validatePool()
	assert.Error(t, err)

	// Realm without fixed localPort allows connections > 1
	err = (&clientConfig{
		Server:      "realm://token@example.com/myrealm",
		Connections: intRef(4),
	}).validatePool()
	assert.NoError(t, err)
}

func TestClientBandwidthSharing(t *testing.T) {
	t.Run("shared splits across pool", func(t *testing.T) {
		hyCfg := &client.Config{}
		c := &clientConfig{
			Bandwidth: clientConfigBandwidth{
				Up:   "100 mbps",
				Down: "200 mbps",
			},
		}
		assert.NoError(t, c.fillBandwidthConfigFor(hyCfg, 4))
		assert.Equal(t, uint64(100_000_000/8/4), hyCfg.BandwidthConfig.MaxTx)
		assert.Equal(t, uint64(200_000_000/8/4), hyCfg.BandwidthConfig.MaxRx)
	})

	t.Run("per-connection keeps full bandwidth", func(t *testing.T) {
		hyCfg := &client.Config{}
		c := &clientConfig{
			Bandwidth: clientConfigBandwidth{
				Up:   "100 mbps",
				Down: "200 mbps",
				Mode: "per-connection",
			},
		}
		assert.NoError(t, c.fillBandwidthConfigFor(hyCfg, 4))
		assert.Equal(t, uint64(100_000_000/8), hyCfg.BandwidthConfig.MaxTx)
		assert.Equal(t, uint64(200_000_000/8), hyCfg.BandwidthConfig.MaxRx)
	})

	t.Run("zero bandwidth stays zero for BBR", func(t *testing.T) {
		hyCfg := &client.Config{}
		c := &clientConfig{}
		assert.NoError(t, c.fillBandwidthConfigFor(hyCfg, 8))
		assert.Zero(t, hyCfg.BandwidthConfig.MaxTx)
		assert.Zero(t, hyCfg.BandwidthConfig.MaxRx)
	})

	t.Run("tiny bandwidth floors at 1", func(t *testing.T) {
		hyCfg := &client.Config{}
		c := &clientConfig{
			Bandwidth: clientConfigBandwidth{
				Up: "10 bps",
			},
		}
		assert.NoError(t, c.fillBandwidthConfigFor(hyCfg, 16))
		assert.Equal(t, uint64(1), hyCfg.BandwidthConfig.MaxTx)
	})
}

func TestClientBuildConfigConcurrentURI(t *testing.T) {
	c := &clientConfig{
		Server:      "hysteria2://pw@127.0.0.1:4433/?insecure=1&sni=example.com",
		Connections: intRef(8),
		Bandwidth: clientConfigBandwidth{
			Up:   "80 mbps",
			Down: "160 mbps",
		},
	}

	var wg sync.WaitGroup
	wg.Add(16)
	for i := 0; i < 16; i++ {
		go func() {
			defer wg.Done()
			hyCfg, err := c.buildClientConfig(8)
			assert.NoError(t, err)
			if hyCfg != nil {
				assert.Equal(t, "pw", hyCfg.Auth)
				assert.Equal(t, "example.com", hyCfg.TLSConfig.ServerName)
				assert.Equal(t, uint64(80_000_000/8/8), hyCfg.BandwidthConfig.MaxTx)
			}
		}()
	}
	wg.Wait()
}
