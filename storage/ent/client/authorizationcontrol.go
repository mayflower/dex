package client

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dexidp/dex/storage"
)

func decodeAuthorizationControl(data []byte) (storage.AuthorizationControl, error) {
	var ac storage.AuthorizationControl
	if err := json.Unmarshal(data, &ac); err != nil {
		return ac, fmt.Errorf("decode authorization control: %w", err)
	}
	return ac, nil
}

// CreateAuthorizationControl saves an authorization control.
func (d *Database) CreateAuthorizationControl(ctx context.Context, ac storage.AuthorizationControl) error {
	data, err := json.Marshal(ac)
	if err != nil {
		return fmt.Errorf("encode authorization control: %w", err)
	}
	if _, err := d.client.AuthorizationControl.Create().SetID(ac.ID).SetData(data).Save(ctx); err != nil {
		return convertDBError("create authorization control: %w", err)
	}
	return nil
}

// GetAuthorizationControl reads an authorization control by ID.
func (d *Database) GetAuthorizationControl(ctx context.Context, id string) (storage.AuthorizationControl, error) {
	row, err := d.client.AuthorizationControl.Get(ctx, id)
	if err != nil {
		return storage.AuthorizationControl{}, convertDBError("get authorization control: %w", err)
	}
	return decodeAuthorizationControl(row.Data)
}

// ListAuthorizationControls reads all authorization controls.
func (d *Database) ListAuthorizationControls(ctx context.Context) ([]storage.AuthorizationControl, error) {
	rows, err := d.client.AuthorizationControl.Query().All(ctx)
	if err != nil {
		return nil, convertDBError("list authorization controls: %w", err)
	}
	controls := make([]storage.AuthorizationControl, 0, len(rows))
	for _, row := range rows {
		ac, err := decodeAuthorizationControl(row.Data)
		if err != nil {
			return nil, err
		}
		controls = append(controls, ac)
	}
	return controls, nil
}

// UpdateAuthorizationControl changes an authorization control by ID.
func (d *Database) UpdateAuthorizationControl(ctx context.Context, id string, updater func(ac storage.AuthorizationControl) (storage.AuthorizationControl, error)) error {
	tx, err := d.BeginTx(ctx)
	if err != nil {
		return convertDBError("update authorization control tx: %w", err)
	}
	row, err := tx.AuthorizationControl.Get(ctx, id)
	if err != nil {
		return rollback(tx, "update authorization control database: %w", err)
	}
	current, err := decodeAuthorizationControl(row.Data)
	if err != nil {
		return rollback(tx, "update authorization control decoding: %w", err)
	}
	updated, err := updater(current)
	if err != nil {
		return rollback(tx, "update authorization control updating: %w", err)
	}
	updated.ID = id
	data, err := json.Marshal(updated)
	if err != nil {
		return rollback(tx, "update authorization control encoding: %w", err)
	}
	if _, err := tx.AuthorizationControl.UpdateOneID(id).SetData(data).Save(ctx); err != nil {
		return rollback(tx, "update authorization control uploading: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return rollback(tx, "update authorization control commit: %w", err)
	}
	return nil
}
