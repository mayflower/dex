package client

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dexidp/dex/storage"
)

func decodeDelegation(data []byte) (storage.Delegation, error) {
	var dl storage.Delegation
	if err := json.Unmarshal(data, &dl); err != nil {
		return dl, fmt.Errorf("decode delegation: %w", err)
	}
	return dl, nil
}

// CreateDelegation saves a delegation.
func (d *Database) CreateDelegation(ctx context.Context, dl storage.Delegation) error {
	data, err := json.Marshal(dl)
	if err != nil {
		return fmt.Errorf("encode delegation: %w", err)
	}
	if _, err := d.client.Delegation.Create().SetID(dl.ID).SetData(data).Save(ctx); err != nil {
		return convertDBError("create delegation: %w", err)
	}
	return nil
}

// GetDelegation reads a delegation by ID.
func (d *Database) GetDelegation(ctx context.Context, id string) (storage.Delegation, error) {
	row, err := d.client.Delegation.Get(ctx, id)
	if err != nil {
		return storage.Delegation{}, convertDBError("get delegation: %w", err)
	}
	return decodeDelegation(row.Data)
}

// ListDelegations reads all delegations.
func (d *Database) ListDelegations(ctx context.Context) ([]storage.Delegation, error) {
	rows, err := d.client.Delegation.Query().All(ctx)
	if err != nil {
		return nil, convertDBError("list delegations: %w", err)
	}
	delegations := make([]storage.Delegation, 0, len(rows))
	for _, row := range rows {
		dl, err := decodeDelegation(row.Data)
		if err != nil {
			return nil, err
		}
		delegations = append(delegations, dl)
	}
	return delegations, nil
}

// DeleteDelegation deletes a delegation by ID.
func (d *Database) DeleteDelegation(ctx context.Context, id string) error {
	if err := d.client.Delegation.DeleteOneID(id).Exec(ctx); err != nil {
		return convertDBError("delete delegation: %w", err)
	}
	return nil
}
