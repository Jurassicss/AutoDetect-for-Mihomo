//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func matchRuleOwnership(newDir, currentDir string) error {
	ownerSource := currentDir
	info, err := os.Stat(ownerSource)
	if errors.Is(err, os.ErrNotExist) {
		ownerSource = filepath.Dir(currentDir)
		info, err = os.Stat(ownerSource)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("rule owner source is not a directory: %s", ownerSource)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read rule directory owner")
	}
	if err := filepath.WalkDir(newDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		current, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot read staged rule owner")
		}
		if current.Uid != owner.Uid || current.Gid != owner.Gid {
			if err := os.Chown(path, int(owner.Uid), int(owner.Gid)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("preserve rule ownership: %w", err)
	}
	return os.Chmod(newDir, info.Mode().Perm())
}
