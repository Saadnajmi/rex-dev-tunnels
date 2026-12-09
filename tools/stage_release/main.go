package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: bazel run //tools/stage_release -- <output-dir>")
		os.Exit(2)
	}
	outDir := os.Args[len(os.Args)-1]
	inputs := os.Args[1 : len(os.Args)-1]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var sums []string
	for _, rloc := range inputs {
		src := resolveRunfile(rloc)
		name := filepath.Base(src)
		dst := filepath.Join(outDir, name)
		sum, err := copyAndHash(src, dst)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sums = append(sums, fmt.Sprintf("%s  %s", sum, name))
	}
	sort.Strings(sums)
	sumText := strings.Join(sums, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(outDir, "SHA256SUMS.txt"), []byte(sumText), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(sumText)
}

func resolveRunfile(rloc string) string {
	trimmed := strings.TrimPrefix(rloc, "_main/")
	if _, err := os.Stat(trimmed); err == nil {
		return trimmed
	}
	return rloc
}

func copyAndHash(src, dst string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	defer out.Close()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
