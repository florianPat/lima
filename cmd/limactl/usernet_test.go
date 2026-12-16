// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"gotest.tools/v3/assert"
)

func TestOwnsPIDFile(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "usernet.pid")
	assert.Assert(t, !ownsPIDFile(pidfile), "missing PID file")

	assert.NilError(t, os.WriteFile(pidfile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644))
	assert.Assert(t, ownsPIDFile(pidfile), "own PID")

	assert.NilError(t, os.WriteFile(pidfile, []byte(strconv.Itoa(os.Getpid()+1)+"\n"), 0o644))
	assert.Assert(t, !ownsPIDFile(pidfile), "other PID")
}
