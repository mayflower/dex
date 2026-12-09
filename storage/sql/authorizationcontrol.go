package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dexidp/dex/storage"
)

// Authorization controls are stored as one JSON document per ID.

func (c *conn) CreateAuthorizationControl(ctx context.Context, ac storage.AuthorizationControl) error {
	data, err := json.Marshal(ac)
	if err != nil {
		return fmt.Errorf("marshal authorization control: %v", err)
	}
	_, err = c.Exec(`insert into authorization_control (id, data) values ($1, $2);`, ac.ID, data)
	if err != nil {
		if c.alreadyExistsCheck(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("insert authorization control: %v", err)
	}
	return nil
}

func (c *conn) GetAuthorizationControl(ctx context.Context, id string) (storage.AuthorizationControl, error) {
	return getAuthorizationControl(c, id)
}

func getAuthorizationControl(q querier, id string) (storage.AuthorizationControl, error) {
	return scanAuthorizationControl(q.QueryRow(`select data from authorization_control where id = $1;`, id))
}

func scanAuthorizationControl(s scanner) (ac storage.AuthorizationControl, err error) {
	var data []byte
	if err = s.Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ac, storage.ErrNotFound
		}
		return ac, fmt.Errorf("select authorization control: %v", err)
	}
	if err := json.Unmarshal(data, &ac); err != nil {
		return ac, fmt.Errorf("unmarshal authorization control: %v", err)
	}
	return ac, nil
}

func (c *conn) UpdateAuthorizationControl(ctx context.Context, id string, updater func(ac storage.AuthorizationControl) (storage.AuthorizationControl, error)) error {
	return c.ExecTx(func(tx *trans) error {
		current, err := getAuthorizationControl(tx, id)
		if err != nil {
			return err
		}
		updated, err := updater(current)
		if err != nil {
			return err
		}
		updated.ID = id
		data, err := json.Marshal(updated)
		if err != nil {
			return fmt.Errorf("marshal authorization control: %v", err)
		}
		if _, err := tx.Exec(`update authorization_control set data = $1 where id = $2;`, data, id); err != nil {
			return fmt.Errorf("update authorization control: %v", err)
		}
		return nil
	})
}

func (c *conn) ListAuthorizationControls(ctx context.Context) ([]storage.AuthorizationControl, error) {
	rows, err := c.Query(`select data from authorization_control;`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var controls []storage.AuthorizationControl
	for rows.Next() {
		ac, err := scanAuthorizationControl(rows)
		if err != nil {
			return nil, err
		}
		controls = append(controls, ac)
	}
	return controls, rows.Err()
}
