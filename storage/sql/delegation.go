package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dexidp/dex/storage"
)

// Delegations are stored as one JSON document per ID.

func (c *conn) CreateDelegation(ctx context.Context, d storage.Delegation) error {
	data, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("marshal delegation: %v", err)
	}
	_, err = c.Exec(`insert into delegation (id, data) values ($1, $2);`, d.ID, data)
	if err != nil {
		if c.alreadyExistsCheck(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("insert delegation: %v", err)
	}
	return nil
}

func (c *conn) GetDelegation(ctx context.Context, id string) (storage.Delegation, error) {
	return scanDelegation(c.QueryRow(`select data from delegation where id = $1;`, id))
}

func scanDelegation(s scanner) (d storage.Delegation, err error) {
	var data []byte
	if err = s.Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return d, storage.ErrNotFound
		}
		return d, fmt.Errorf("select delegation: %v", err)
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return d, fmt.Errorf("unmarshal delegation: %v", err)
	}
	return d, nil
}

func (c *conn) ListDelegations(ctx context.Context) ([]storage.Delegation, error) {
	rows, err := c.Query(`select data from delegation;`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var delegations []storage.Delegation
	for rows.Next() {
		d, err := scanDelegation(rows)
		if err != nil {
			return nil, err
		}
		delegations = append(delegations, d)
	}
	return delegations, rows.Err()
}

func (c *conn) DeleteDelegation(ctx context.Context, id string) error {
	return c.delete("delegation", "id", id)
}
