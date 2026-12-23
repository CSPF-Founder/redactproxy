package rules

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestMain lets a test start this binary as another process that takes
// the lock and holds it, or adds one entry under it.
func TestMain(m *testing.M) {
	path := os.Getenv("RULES_LOCK_HELPER")
	if path == "" {
		os.Exit(m.Run())
	}
	err := WithLock(path, func() error {
		add := os.Getenv("RULES_LOCK_ADD")
		if add == "" {
			fmt.Println("held")
			select {}
		}
		cfg, err := Load(path)
		if err != nil {
			return err
		}
		cfg.Block = append(cfg.Block, Entry{Value: add})
		return cfg.Save(path)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func lockHelper(path, add string) *exec.Cmd {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "RULES_LOCK_HELPER="+path, "RULES_LOCK_ADD="+add)
	return cmd
}

// A process killed while it holds the lock does not block the next one.
func TestWithLock_HolderKilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	cmd := lockHelper(path, "")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "held\n" {
		t.Fatalf("helper said %q, %v", line, err)
	}
	if _, held, _ := tryLock(path + ".lock"); held {
		t.Fatal("got the lock while another process holds it")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	start := time.Now()
	if err := WithLock(path, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v", took)
	}
}

// A lock file left by an older version, which only created it.
func TestWithLock_LeftoverFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WithLock(path, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestWithLock_TwelveProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if out, err := lockHelper(path, fmt.Sprintf("client-%d", i)).CombinedOutput(); err != nil {
				t.Errorf("process %d: %v: %s", i, err, out)
			}
		})
	}
	wg.Wait()
	cfg, err := Load(path)
	if err != nil || len(cfg.Block) != 12 {
		t.Fatalf("%d entries of 12, %v", len(cfg.Block), err)
	}
}
