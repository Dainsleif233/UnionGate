package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// download writes the asset to dst and verifies its size and sha256.
// A failed download must not be left behind as a usable file.
func download(ctx context.Context, loc location, proxy, dst string, asset Asset) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	body, err := loc.open(ctx, proxy)
	if err != nil {
		return fmt.Errorf("cannot download %s: %w", loc.path, err)
	}
	defer func() { _ = body.Close() }()

	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = cerr
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, asset.Size+1))
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if n != asset.Size {
		return fmt.Errorf("downloaded %d bytes, the manifest says %d", n, asset.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, asset.Sha256) {
		return fmt.Errorf("sha256 mismatch: downloaded %s, the manifest says %s", got, asset.Sha256)
	}
	return f.Sync()
}
