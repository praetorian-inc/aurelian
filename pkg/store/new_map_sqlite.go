//go:build compute

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// The database that all maps of this process share. It holds data of the scanned
// account, so its folder is private to the user and CloseCache deletes it.
var (
	cacheMu  sync.Mutex
	cacheDB  *sql.DB
	cacheDir string
)

func sharedDB() (*sql.DB, error) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if stopped.Load() {
		return nil, errors.New("the cache was stopped") // see waitIfStopped in NewMapMethods
	}
	if cacheDB != nil {
		return cacheDB, nil
	}

	dir, err := os.MkdirTemp("", "aurelian-cache-") // mode 0700
	if err != nil {
		return nil, err
	}
	db, err := OpenSQLiteDB(filepath.Join(dir, "cache.db"))
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	cacheDB, cacheDir = db, dir
	return db, nil
}

// NewMapMethods creates a new MapMethods backend. With the compute build tag,
// this returns a disk-backed SQLite map.
func NewMapMethods[T any]() MapMethods[T] {
	db, err := sharedDB()
	if err != nil {
		waitIfStopped()
		panic(fmt.Sprintf("store: failed to open sqlite db: %v", err))
	}

	m, err := NewSQLiteMap[T](db)
	if err != nil {
		waitIfStopped()
		panic(fmt.Sprintf("store: failed to create sqlite map: %v", err))
	}

	return m
}

// StopCache deletes the database files while the scan still runs, because the
// process is about to exit. From then on, every use of a map whose data is gone
// waits for the exit. Otherwise the scan would continue with empty maps and write
// a result that looks complete. Nothing clears this state, so call StopCache only
// if os.Exit follows. To keep the process running, call CloseCache instead.
func StopCache() {
	stopped.Store(true) // before the lock, so that no new database is created
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if err := deleteCache(); err != nil {
		slog.Warn("could not delete the temporary cache", "error", err)
	}
}

// CloseCache closes the shared database and deletes its files. Call it before the
// process ends, also after an error. Existing maps are unusable afterwards; a new
// map starts a new database.
func CloseCache() error {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	return deleteCache()
}

// deleteCache needs cacheMu.
func deleteCache() error {
	if cacheDB == nil {
		return nil
	}

	// Delete the files first, because closing can wait for a running query. Windows
	// cannot delete open files, so try again afterwards.
	_ = os.RemoveAll(cacheDir)
	closeErr := cacheDB.Close()
	removeErr := os.RemoveAll(cacheDir)
	cacheDB, cacheDir = nil, ""
	if removeErr != nil {
		removeErr = fmt.Errorf("store: delete cache files: %w", removeErr)
	}
	return errors.Join(removeErr, closeErr)
}
