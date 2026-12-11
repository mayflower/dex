package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dexidp/dex/storage"
)

// detailTypesValue stores a resource's authorization details types as
// JSON, NULL for none.
func detailTypesValue(types []storage.AuthorizationDetailType) (interface{}, error) {
	if len(types) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(types)
	if err != nil {
		return nil, fmt.Errorf("marshal resource authorization details types: %v", err)
	}
	return b, nil
}

func encodeResource(r storage.Resource) (scopes, grants []byte, err error) {
	if scopes, err = json.Marshal(r.Scopes); err != nil {
		return nil, nil, fmt.Errorf("marshal resource scopes: %v", err)
	}
	if grants, err = json.Marshal(r.Grants); err != nil {
		return nil, nil, fmt.Errorf("marshal resource grants: %v", err)
	}
	return scopes, grants, nil
}

func (c *conn) CreateResource(ctx context.Context, r storage.Resource) error {
	scopes, grants, err := encodeResource(r)
	if err != nil {
		return err
	}
	types, err := detailTypesValue(r.AuthorizationDetailTypes)
	if err != nil {
		return err
	}
	_, err = c.Exec(`
		insert into oauth_resource (
			id, name, scopes, access_token_lifetime, grants,
			authorization_detail_types
		)
		values (
			$1, $2, $3, $4, $5, $6
		);
	`, r.ID, r.Name, scopes, int64(r.AccessTokenLifetime), grants, types)
	if err != nil {
		if c.alreadyExistsCheck(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("insert resource: %v", err)
	}
	return nil
}

func (c *conn) UpdateResource(ctx context.Context, id string, updater func(r storage.Resource) (storage.Resource, error)) error {
	return c.ExecTx(func(tx *trans) error {
		current, err := getResource(tx, id)
		if err != nil {
			return err
		}
		updated, err := updater(current)
		if err != nil {
			return err
		}
		scopes, grants, err := encodeResource(updated)
		if err != nil {
			return err
		}
		types, err := detailTypesValue(updated.AuthorizationDetailTypes)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`
			update oauth_resource
			set
				name = $1,
				scopes = $2,
				access_token_lifetime = $3,
				grants = $4,
				authorization_detail_types = $5
			where id = $6;
		`, updated.Name, scopes, int64(updated.AccessTokenLifetime), grants, types, id)
		if err != nil {
			return fmt.Errorf("update resource: %v", err)
		}
		return nil
	})
}

func (c *conn) GetResource(ctx context.Context, id string) (storage.Resource, error) {
	return getResource(c, id)
}

func getResource(q querier, id string) (storage.Resource, error) {
	return scanResource(q.QueryRow(`
		select id, name, scopes, access_token_lifetime, grants,
			authorization_detail_types
		from oauth_resource
		where id = $1;
	`, id))
}

func scanResource(s scanner) (r storage.Resource, err error) {
	var scopes, grants []byte
	var lifetime int64
	if err = s.Scan(&r.ID, &r.Name, &scopes, &lifetime, &grants, nullableJSON{&r.AuthorizationDetailTypes}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, storage.ErrNotFound
		}
		return r, fmt.Errorf("select resource: %v", err)
	}
	r.AccessTokenLifetime = time.Duration(lifetime)
	if err := json.Unmarshal(scopes, &r.Scopes); err != nil {
		return r, fmt.Errorf("unmarshal resource scopes: %v", err)
	}
	if err := json.Unmarshal(grants, &r.Grants); err != nil {
		return r, fmt.Errorf("unmarshal resource grants: %v", err)
	}
	return r, nil
}

func (c *conn) ListResources(ctx context.Context) ([]storage.Resource, error) {
	rows, err := c.Query(`
		select id, name, scopes, access_token_lifetime, grants,
			authorization_detail_types
		from oauth_resource;
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var resources []storage.Resource
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		resources = append(resources, r)
	}
	return resources, rows.Err()
}

func (c *conn) DeleteResource(ctx context.Context, id string) error {
	return c.delete("oauth_resource", "id", id)
}
