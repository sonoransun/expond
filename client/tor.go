package main

import (
	"bufio"
	"fmt"
	"io/ioutil"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// hasBridgeConfig returns true if the client has bridge lines configured.
func (c *client) hasBridgeConfig() bool {
	return len(c.bridgeLines) > 0
}

// startManagedTor launches a managed Tor process with the configured bridge
// lines. It finds a free port, writes a torrc, launches the tor binary, and
// waits for it to bootstrap. On success, c.torAddress is set to the managed
// Tor's SOCKS port.
func (c *client) startManagedTor() error {
	port, err := findFreePort()
	if err != nil {
		return fmt.Errorf("failed to find free port for managed Tor: %s", err)
	}

	dataDir, err := ioutil.TempDir("", "pond-tor-")
	if err != nil {
		return fmt.Errorf("failed to create temp dir for managed Tor: %s", err)
	}
	c.managedTorDataDir = dataDir

	torrcPath := filepath.Join(dataDir, "torrc")
	if err := c.writeTorrc(torrcPath, port); err != nil {
		os.RemoveAll(dataDir)
		c.managedTorDataDir = ""
		return fmt.Errorf("failed to write torrc: %s", err)
	}

	cmd := exec.Command("tor", "-f", torrcPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		os.RemoveAll(dataDir)
		c.managedTorDataDir = ""
		return fmt.Errorf("failed to create stdout pipe: %s", err)
	}

	if err := cmd.Start(); err != nil {
		os.RemoveAll(dataDir)
		c.managedTorDataDir = ""
		return fmt.Errorf("failed to start tor: %s", err)
	}
	c.managedTorCmd = cmd

	// Wait for Tor to bootstrap, with a 120-second timeout.
	bootstrapped := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			c.log.Printf("tor: %s", line)
			if strings.Contains(line, "Bootstrapped 100%") {
				bootstrapped <- true
				return
			}
		}
		bootstrapped <- false
	}()

	select {
	case ok := <-bootstrapped:
		if !ok {
			c.stopManagedTor()
			return fmt.Errorf("tor process exited before bootstrapping")
		}
	case <-time.After(120 * time.Second):
		c.stopManagedTor()
		return fmt.Errorf("tor failed to bootstrap within 120 seconds")
	}

	c.torAddress = fmt.Sprintf("127.0.0.1:%d", port)
	c.log.Printf("Managed Tor started on %s", c.torAddress)
	return nil
}

// stopManagedTor sends SIGINT to the managed Tor process, waits up to 5
// seconds for it to exit, then kills it if necessary. It also removes the
// temporary data directory.
func (c *client) stopManagedTor() {
	if c.managedTorCmd == nil || c.managedTorCmd.Process == nil {
		return
	}

	c.log.Printf("Stopping managed Tor process")

	// Send SIGINT for graceful shutdown.
	c.managedTorCmd.Process.Signal(syscall.SIGINT)

	done := make(chan error, 1)
	go func() {
		done <- c.managedTorCmd.Wait()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		c.log.Printf("Managed Tor did not exit after SIGINT, killing")
		c.managedTorCmd.Process.Kill()
		<-done
	}

	c.managedTorCmd = nil

	if len(c.managedTorDataDir) > 0 {
		os.RemoveAll(c.managedTorDataDir)
		c.managedTorDataDir = ""
	}
}

// writeTorrc generates a torrc file at the given path for a managed Tor
// instance using the configured bridge lines and pluggable transport path.
func (c *client) writeTorrc(path string, socksPort int) error {
	var lines []string

	lines = append(lines, fmt.Sprintf("SocksPort %d", socksPort))
	lines = append(lines, fmt.Sprintf("DataDirectory %s", c.managedTorDataDir))
	lines = append(lines, "UseBridges 1")
	lines = append(lines, "Log notice stdout")

	// Generate ClientTransportPlugin lines from bridge transport types.
	transportTypes := extractTransportTypes(c.bridgeLines)
	if len(transportTypes) > 0 && len(c.pluggableTransportPath) > 0 {
		for _, t := range transportTypes {
			lines = append(lines, fmt.Sprintf("ClientTransportPlugin %s exec %s", t, c.pluggableTransportPath))
		}
	}

	for _, bridge := range c.bridgeLines {
		lines = append(lines, fmt.Sprintf("Bridge %s", bridge))
	}

	content := strings.Join(lines, "\n") + "\n"
	return ioutil.WriteFile(path, []byte(content), 0600)
}

// extractTransportTypes parses bridge lines and returns a deduplicated list of
// transport type names. A transport type is the first token of a bridge line
// if that token is non-numeric (i.e., not an IP address). For example, the
// bridge line "obfs4 1.2.3.4:443 FP ..." has transport type "obfs4".
func extractTransportTypes(bridgeLines []string) []string {
	seen := make(map[string]bool)
	var types []string

	for _, line := range bridgeLines {
		line = strings.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		first := fields[0]
		// If the first character is a digit, it's an IP address, not a
		// transport type.
		if len(first) > 0 && first[0] >= '0' && first[0] <= '9' {
			continue
		}
		if !seen[first] {
			seen[first] = true
			types = append(types, first)
		}
	}

	return types
}

// findFreePort asks the OS for a free TCP port on localhost.
func findFreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port, nil
}

// loadBridgeFlags populates bridge configuration from command-line flags.
// This is called before Start() so that managed Tor can be launched for
// new account creation.
func loadBridgeFlags(c *client, bridgesFile, transportPath string) {
	if len(bridgesFile) > 0 {
		lines, err := readBridgeFile(bridgesFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to read bridges file: %s\n", err)
			os.Exit(1)
		}
		if len(lines) > 0 {
			c.bridgeLines = lines
		}
	}
	if len(transportPath) > 0 {
		c.pluggableTransportPath = transportPath
	}
}

// readBridgeFile reads bridge lines from a text file, skipping blank lines
// and lines starting with '#'.
func readBridgeFile(path string) ([]string, error) {
	data, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		lines = append(lines, line)
	}
	return lines, nil
}
