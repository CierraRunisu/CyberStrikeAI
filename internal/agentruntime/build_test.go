package agentruntime

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSourceAddressedWorkerRejectsStaleBundleAndSupportsRollback(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	runtimeRoot := filepath.Join(root, "runtime", "pi")
	if err := os.MkdirAll(filepath.Join(runtimeRoot, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"package.json", "package-lock.json", "tsconfig.json"} {
		if err := os.WriteFile(filepath.Join(runtimeRoot, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(runtimeRoot, "src", "worker.ts")
	os.WriteFile(source, []byte("version one"), 0o600)
	hash, err := SourceFingerprint(runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(runtimeRoot, ".builds", hash)
	os.MkdirAll(filepath.Join(bundle, "dist"), 0o700)
	os.WriteFile(filepath.Join(bundle, "dist", "worker.js"), []byte("worker"), 0o600)
	if _, err := ResolveWorker(""); err == nil {
		t.Fatal("unpublished bundle was selected")
	}
	os.WriteFile(filepath.Join(bundle, ".ready"), []byte(hash), 0o600)
	worker, err := ResolveWorker("")
	if err != nil {
		t.Fatal(err)
	}
	if worker != filepath.Join(bundle, "dist", "worker.js") {
		t.Fatalf("wrong worker: %s", worker)
	}
	os.WriteFile(source, []byte("version two"), 0o600)
	if _, err := ResolveWorker(""); err == nil {
		t.Fatal("stale source bundle was selected")
	}
	os.WriteFile(source, []byte("version one"), 0o600)
	if restored, err := ResolveWorker(""); err != nil || restored != worker {
		t.Fatalf("rollback lost original bundle: %s %v", restored, err)
	}
}

func TestPruneRuntimeBundlesKeepsNewestAndProtectsActiveOrRecent(t *testing.T) {
	cache := t.TempDir()
	now := time.Now()
	makeBundle := func(name string, age time.Duration) {
		dir := filepath.Join(cache, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ready := filepath.Join(dir, ".ready")
		if err := os.WriteFile(ready, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-age)
		if err := os.Chtimes(ready, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	makeBundle("b1-oldest-active", 5*time.Hour)
	makeBundle("b2-old-evict", 4*time.Hour)
	makeBundle("b3-old-keep", 3*time.Hour)
	makeBundle("b4-newest-keep", 2*time.Hour)
	makeBundle("b5-very-recent-protected", 2*time.Minute)

	// Staging directories must never be touched by bundle pruning.
	staging := filepath.Join(cache, ".staging-12345")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	pruneRuntimeBundles(cache, "b1-oldest-active", 3, 15*time.Minute)

	// Kept top-3: b1-oldest-active (pinned active), b5 (2m old), b4 (2h old).
	// b3 (3h) and b2 (4h) exceed keep=3 and are older than 15m -> pruned.
	for _, want := range []string{"b1-oldest-active", "b4-newest-keep", "b5-very-recent-protected", ".staging-12345"} {
		if _, err := os.Stat(filepath.Join(cache, want)); err != nil {
			t.Fatalf("expected %s to be retained, stat err: %v", want, err)
		}
	}
	for _, gone := range []string{"b2-old-evict", "b3-old-keep"} {
		if _, err := os.Stat(filepath.Join(cache, gone)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be pruned, stat err: %v", gone, err)
		}
	}
}
