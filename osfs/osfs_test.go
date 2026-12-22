// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package osfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/tailscale/nfsv4"
)

func TestLookup(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	file := filepath.Join(root, "file.txt")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{
		"parent_dir":   filepath.Join("..", filepath.Base(root)),
		"outside_root": filepath.Join("..", "..", "win.ini"),
		"backslash":    `..\..\win.ini`,
	}
	for _, tt := range []struct {
		name    string
		wantErr error
	}{
		{"file.txt", nil},
		{"missing", fs.ErrNotExist},
		{"..", nfsv4.ErrNoEnt},
		{"parent_dir", nfsv4.ErrNoEnt},
		{"outside_root", nfsv4.ErrNoEnt},
		{"backslash", fs.ErrNotExist},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := tt.name
			if n, ok := names[tt.name]; ok {
				name = n
			}
			n, err := osDir{osNode{path: root}}.Lookup(nil, name)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Lookup(%q) = %v, %v; want %v", name, n, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Lookup(%q): %v", name, err)
			}
			if _, ok := n.(osFile); !ok {
				t.Errorf("Lookup(%q) = %T; want osFile", name, n)
			}
		})
	}
}
