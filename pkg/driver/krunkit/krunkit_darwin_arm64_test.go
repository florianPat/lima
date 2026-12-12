// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package krunkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gotest.tools/v3/assert"

	"github.com/lima-vm/lima/v2/pkg/limatype"
	"github.com/lima-vm/lima/v2/pkg/limatype/filenames"
	"github.com/lima-vm/lima/v2/pkg/store"
)

func TestBlockDeviceArgsAttachesCIDataLast(t *testing.T) {
	t.Setenv("LIMA_HOME", t.TempDir())
	var diskPaths []string
	for _, name := range []string{"data0", "data1"} {
		dir, err := store.DiskDir(name)
		assert.NilError(t, err)
		assert.NilError(t, os.MkdirAll(dir, 0o755))
		path := filepath.Join(dir, filenames.DataDisk)
		assert.NilError(t, os.WriteFile(path, make([]byte, 1<<20), 0o644))
		diskPaths = append(diskPaths, path)
	}
	inst := &limatype.Instance{
		Dir: t.TempDir(),
		Config: &limatype.LimaYAML{
			AdditionalDisks: []limatype.Disk{{Name: "data0"}, {Name: "data1"}},
		},
	}

	args, err := blockDeviceArgs(inst)
	assert.NilError(t, err)

	var paths []string
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "virtio-blk,path="); ok {
			paths = append(paths, strings.TrimSuffix(p, ",format=raw"))
		}
	}
	assert.DeepEqual(t, paths, []string{
		filepath.Join(inst.Dir, filenames.Disk),
		diskPaths[0],
		diskPaths[1],
		filepath.Join(inst.Dir, filenames.CIDataISO),
	})
}
