package config

import (
	"path/filepath"
	"strings"
)

// hostFiles is where the cert-extractor container sees the folders from
// CertFolders. Under a prefix, so that they can't hide its own files.
const hostFiles = "/host"

// CertFolders returns the folders on the host that hold the certificate and key
// of tls.provider custom, for mounting them into the cert-extractor. Folders
// rather than the files, because a renewal often replaces the files.
func (t TLSConfig) CertFolders() []string {
	var folders []string
	for _, file := range []string{t.CertPath, t.KeyPath} {
		if !filepath.IsAbs(file) {
			continue
		}
		folder := certFolder(file)
		switch {
		case len(folders) == 1 && inFolder(folder, folders[0]):
		case len(folders) == 1 && inFolder(folders[0], folder):
			folders[0] = folder
		default:
			folders = append(folders, folder)
		}
	}
	return folders
}

// certFolder returns the folder to mount for one file. Certbot's live/<name>/
// holds links into archive/ next to live/, so that is the folder above live/.
func certFolder(file string) string {
	folder := filepath.Dir(file)
	if live := filepath.Dir(folder); filepath.Base(live) == "live" {
		return filepath.Dir(live)
	}
	return folder
}

func inFolder(path, folder string) bool {
	rel, err := filepath.Rel(folder, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// InExtractor returns where the cert-extractor sees a file or folder of the host.
func (t TLSConfig) InExtractor(path string) string {
	if path == "" {
		return ""
	}
	return hostFiles + filepath.Clean(path)
}
