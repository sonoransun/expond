package main

import (
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractTransportTypes(t *testing.T) {
	tests := []struct {
		name   string
		lines  []string
		expect []string
	}{
		{
			"obfs4 bridge",
			[]string{"obfs4 1.2.3.4:443 FINGERPRINT cert=xxx iat-mode=0"},
			[]string{"obfs4"},
		},
		{
			"plain bridge (IP only)",
			[]string{"1.2.3.4:443 FINGERPRINT"},
			nil,
		},
		{
			"multiple transport types",
			[]string{
				"obfs4 1.2.3.4:443 FP cert=a iat-mode=0",
				"meek_lite 0.0.2.0:2 FP url=https://example.com",
				"obfs4 5.6.7.8:9001 FP cert=b iat-mode=0",
			},
			[]string{"obfs4", "meek_lite"},
		},
		{
			"empty lines",
			[]string{"", "  ", "obfs4 1.2.3.4:443 FP"},
			[]string{"obfs4"},
		},
		{
			"no lines",
			nil,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractTransportTypes(tt.lines)
			if len(got) != len(tt.expect) {
				t.Fatalf("got %v, want %v", got, tt.expect)
			}
			for i := range got {
				if got[i] != tt.expect[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], tt.expect[i])
				}
			}
		})
	}
}

func TestHasBridgeConfig(t *testing.T) {
	c := &client{}
	if c.hasBridgeConfig() {
		t.Fatal("empty client should not have bridge config")
	}

	c.bridgeLines = []string{"obfs4 1.2.3.4:443 FP"}
	if !c.hasBridgeConfig() {
		t.Fatal("client with bridge lines should have bridge config")
	}
}

func TestWriteTorrc(t *testing.T) {
	dir, err := ioutil.TempDir("", "pond-test-torrc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	c := &client{
		bridgeLines:            []string{"obfs4 1.2.3.4:443 FP cert=abc iat-mode=0"},
		pluggableTransportPath: "/usr/bin/obfs4proxy",
		managedTorDataDir:      dir,
	}

	torrcPath := filepath.Join(dir, "torrc")
	if err := c.writeTorrc(torrcPath, 9999); err != nil {
		t.Fatal(err)
	}

	data, err := ioutil.ReadFile(torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)

	checks := []string{
		"SocksPort 9999",
		"DataDirectory " + dir,
		"UseBridges 1",
		"Log notice stdout",
		"ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy",
		"Bridge obfs4 1.2.3.4:443 FP cert=abc iat-mode=0",
	}
	for _, check := range checks {
		if !strings.Contains(content, check) {
			t.Errorf("torrc missing expected line: %q\nContent:\n%s", check, content)
		}
	}
}

func TestWriteTorrcNoTransport(t *testing.T) {
	dir, err := ioutil.TempDir("", "pond-test-torrc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	c := &client{
		bridgeLines:       []string{"1.2.3.4:443 FP"},
		managedTorDataDir: dir,
	}

	torrcPath := filepath.Join(dir, "torrc")
	if err := c.writeTorrc(torrcPath, 8888); err != nil {
		t.Fatal(err)
	}

	data, err := ioutil.ReadFile(torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)

	if strings.Contains(content, "ClientTransportPlugin") {
		t.Error("torrc should not contain ClientTransportPlugin for plain bridges")
	}
	if !strings.Contains(content, "Bridge 1.2.3.4:443 FP") {
		t.Errorf("torrc missing bridge line\nContent:\n%s", content)
	}
}

func TestReadBridgeFile(t *testing.T) {
	dir, err := ioutil.TempDir("", "pond-test-bridges-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "bridges.txt")
	content := `# This is a comment
obfs4 1.2.3.4:443 FP cert=abc iat-mode=0

# Another comment
meek_lite 0.0.2.0:2 FP url=https://example.com

`
	if err := ioutil.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	lines, err := readBridgeFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %v", len(lines), lines)
	}
	if lines[0] != "obfs4 1.2.3.4:443 FP cert=abc iat-mode=0" {
		t.Errorf("line 0 = %q", lines[0])
	}
	if lines[1] != "meek_lite 0.0.2.0:2 FP url=https://example.com" {
		t.Errorf("line 1 = %q", lines[1])
	}
}

func TestReadBridgeFileNotFound(t *testing.T) {
	_, err := readBridgeFile("/nonexistent/bridges.txt")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}
