package client

import (
	"context"

	"github.com/dexidp/dex/storage"
)

// CreateReplayEntry inserts a replay entry. The unique ID makes the insert the
// atomic check-and-record: a duplicate fails with storage.ErrAlreadyExists.
func (d *Database) CreateReplayEntry(ctx context.Context, e storage.ReplayEntry) error {
	_, err := d.client.ReplayEntry.Create().
		SetID(e.ID).
		// Save utc time into database because ent doesn't support comparing dates with different timezones
		SetExpiry(e.Expiry.UTC()).
		Save(ctx)
	if err != nil {
		return convertDBError("create replay entry: %w", err)
	}
	return nil
}
