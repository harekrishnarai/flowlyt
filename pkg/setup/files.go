/*
Copyright 2025 Hare Krishna Rai

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package setup

import (
	stderrors "errors"
	"io/fs"
	"os"
	"path/filepath"
)

// backupSuffix is appended once to every file Flowlyt modifies.
const backupSuffix = ".flowlyt-backup"

// writeFileAtomic writes data to a temporary file beside path and renames it
// into place, so a crash or full disk never leaves a truncated config or
// binary. The parent directory is created when missing.
func writeFileAtomic(path string, data []byte, mode fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".flowlyt-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if closeErr := tmp.Close(); closeErr != nil {
		err = closeErr
		return err
	}
	return os.Rename(tmpName, path)
}

// backupFile copies the original contents to <path>.flowlyt-backup, but only
// once: later modifications keep the first backup so users can always return
// to the pre-Flowlyt file.
func backupFile(path string, original []byte) error {
	backup := path + backupSuffix
	if _, err := os.Stat(backup); err == nil {
		return nil
	} else if !stderrors.Is(err, os.ErrNotExist) {
		return err
	}
	mode := fs.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	return writeFileAtomic(backup, original, mode)
}

// fileMode returns the existing permissions of path, or fallback when the
// file does not exist yet.
func fileMode(path string, fallback fs.FileMode) fs.FileMode {
	if info, err := os.Stat(path); err == nil {
		return info.Mode().Perm()
	}
	return fallback
}
