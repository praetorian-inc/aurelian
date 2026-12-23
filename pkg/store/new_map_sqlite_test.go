//go:build compute

package store

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCloseCacheDeletesTheFiles(t *testing.T) {
	require.NoError(t, CloseCache(), "an earlier test may have opened the database")
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	t.Setenv("TMP", temp) // Windows

	for range 2 { // a closed cache can be used again
		m := NewMap[string]()
		m.Set("key", "value")
		got, ok := m.Get("key")
		assert.True(t, ok)
		assert.Equal(t, "value", got)

		folders, err := filepath.Glob(filepath.Join(temp, "aurelian-cache-*"))
		require.NoError(t, err)
		require.Len(t, folders, 1)
		if runtime.GOOS != "windows" {
			info, err := os.Stat(folders[0])
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "only the user may read the data")
		}

		require.NoError(t, CloseCache())
		left, err := os.ReadDir(temp)
		require.NoError(t, err)
		assert.Empty(t, left)
	}
	require.NoError(t, CloseCache(), "closing twice is fine")
}

// The collectors of a scan create their maps at the same time.
func TestMapsCanBeCreatedInParallel(t *testing.T) {
	for range 30 {
		require.NoError(t, CloseCache())
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				assert.NotPanics(t, func() { NewMap[string]().Set("key", "value") })
			})
		}
		wg.Wait()
	}
	require.NoError(t, CloseCache())
}
