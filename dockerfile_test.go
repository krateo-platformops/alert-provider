package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDockerfile_BuildsFromWhatItCopies compiles the provider from exactly the sources the
// Dockerfile copies, with the build command the Dockerfile runs. The image is built only when
// a release is tagged, so without this a source file the Dockerfile does not copy, or a build
// line that names one file of a package that has several, is found after the tag exists.
func TestDockerfile_BuildsFromWhatItCopies(t *testing.T) {
	raw, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	// Only the builder stage: everything before the second FROM.
	stage := string(raw)
	if froms := regexp.MustCompile(`(?m)^FROM `).FindAllStringIndex(stage, -1); len(froms) > 1 {
		stage = stage[:froms[1][0]]
	}
	dst := t.TempDir()
	copyRe := regexp.MustCompile(`(?m)^COPY\s+(\S+)\s+(\S+)\s*$`)
	for _, m := range copyRe.FindAllStringSubmatch(stage, -1) {
		srcs, err := filepath.Glob(m[1])
		if err != nil || len(srcs) == 0 {
			t.Fatalf("COPY %s: matches nothing in the repository", m[1])
		}
		for _, src := range srcs {
			if strings.HasSuffix(src, "_test.go") {
				continue // copied into the image's build stage, never compiled by go build
			}
			copyTree(t, src, filepath.Join(dst, filepath.Clean(src)))
		}
	}
	buildRe := regexp.MustCompile(`(?m)^RUN .*\bgo build\b.* -o \S+ (\S+)\s*$`)
	b := buildRe.FindStringSubmatch(stage)
	if b == nil {
		t.Fatal("no `go build ... -o <out> <target>` line in the builder stage")
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(t.TempDir(), "alert-provider"), b[1])
	cmd.Dir = dst
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the Dockerfile's sources do not build with its own command (go build %s): %v\n%s", b[1], err, out)
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
